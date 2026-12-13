"""API サーバ(標準ライブラリの http.server をもとにした、読み取り専用の REST + WebSocket)。

防御(信頼できない入力の送り手が、同じ PC のブラウザ・プロセスだという前提):
  * ループバックにしか bind しない(設定の検査 + 接続元もループバックか確認)。root では動かさない(Service が検査)。
  * 1 つの要求ごとに、Host(DNS リバインディング)→ Origin(他サイトのページ)→ 本文の拒否 → トークン の順に検査する。
  * 要求の読み取りに、大きさ(16 KiB)と時間(合計 request_timeout_s)の上限。GET 以外・本文つきの要求は拒否。
  * 同時接続・WebSocket の数に上限。遅い WebSocket クライアントは切る(サーバに溜めない: 受け取れるのは常に最新の 1 つ)。
  * 応答は ASCII の JSON だけ。`nosniff`、`no-store`、CSP `default-src 'none'`。CORS のヘッダは出さない。
"""

from __future__ import annotations

import json
import logging
import select
import socket
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from netsentinel.api import wsproto
from netsentinel.api.auth import TokenAuth, bearer_token
from netsentinel.api.guard import Guard
from netsentinel.api.hub import dumps
from netsentinel.api.params import ApiHttpError
from netsentinel.api.routes import ApiContext, dispatch
from netsentinel.api.ui import CSP, SECURITY_HEADERS, Asset, UiAssets
from netsentinel.config.schema import ApiSection
from netsentinel.core.errors import ApiError

log = logging.getLogger("netsentinel.api")

MAX_REQUEST_BYTES = 16 * 1024  # 要求行 + ヘッダの合計の上限
MAX_PATH_LEN = 2048
WS_PATH = "/api/v1/ws"
WS_MAX_MESSAGE = 4096  # クライアント → サーバのメッセージの上限(認証と ping だけ)
WS_MAX_MSGS_PER_S = 20
_SECURITY_HEADERS = (
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)


class _TooLarge(Exception):
    pass


class _BudgetReader:
    """要求行・ヘッダの読み取りに、大きさと(合計の)時間の上限をかける。"""

    def __init__(self, inner: Any, max_bytes: int, deadline_s: float) -> None:
        self._inner, self._remaining = inner, max_bytes
        self._deadline = time.monotonic() + deadline_s

    def readline(self, limit: int = -1) -> bytes:
        if time.monotonic() > self._deadline:
            raise TimeoutError("要求の読み取りが遅すぎます")
        want = self._remaining + 1 if limit < 0 else min(limit, self._remaining + 1)
        data = self._inner.readline(want)
        self._remaining -= len(data)
        if self._remaining < 0:
            raise _TooLarge
        return data

    def read(self, n: int = -1) -> bytes:  # 本文は読まない方針(使われたら空を返す)
        return b""

    def close(self) -> None:
        self._inner.close()

    def flush(self) -> None:
        pass


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    rbufsize = 0  # 読み過ぎない(WebSocket に切り替えたあと、バッファに別のデータが残らないように)
    server: ApiHttpServer

    def version_string(self) -> str:
        return "netsentinel"  # Python のバージョンなどを教えない

    def setup(self) -> None:
        self.timeout = self.server.cfg.request_timeout_s
        super().setup()
        self.rfile = _BudgetReader(self.rfile, MAX_REQUEST_BYTES, self.server.cfg.request_timeout_s)  # type: ignore[assignment]

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except _TooLarge:
            self.server.count("request_too_large")
            self.close_connection = True
            self._respond_error(431, "header_too_large", "リクエストが大きすぎます")

    # ---- ログ(要求の内容は攻撃者が決める: 必ず %r 相当で、デバッグ以外には出さない)
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        log.debug("http %s", (format % args)[:200].encode("ascii", "backslashreplace").decode("ascii"))

    # ---- 応答
    def _send(self, status: int, body: bytes, headers: tuple[tuple[str, str], ...] = (), content_type: str = "application/json") -> None:
        self.close_connection = True
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for k, v in _SECURITY_HEADERS + headers:
                self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (OSError, ValueError):
            pass  # 相手が先に切った

    def _send_asset(self, asset: Asset) -> None:
        self.close_connection = True
        headers = [("ETag", asset.etag), ("Cache-Control", "no-cache"), *SECURITY_HEADERS]  # no-cache: 毎回、ETag で更新の有無だけ確かめる
        if asset.is_html:
            headers.append(("Content-Security-Policy", CSP))
        try:
            if self.headers.get("If-None-Match") == asset.etag:
                self.send_response(304)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Connection", "close")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", asset.content_type)
            self.send_header("Content-Length", str(len(asset.body)))
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(asset.body)
        except (OSError, ValueError):
            pass

    def _respond_error(self, status: int, code: str, message: str, headers: tuple[tuple[str, str], ...] = ()) -> None:
        self._send(status, dumps({"error": {"code": code, "message": message}}), headers)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:  # type: ignore[override]
        # 基底クラスが作る HTML ではなく、JSON で返す(要求の内容を応答に埋め込まない)
        self._respond_error(code, "http_error", self.responses.get(code, ("エラー",))[0])

    def _method_not_allowed(self) -> None:
        self.server.count("method_not_allowed")
        self._respond_error(405, "method_not_allowed", "この API は読み取り専用です(GET だけ)", (("Allow", "GET"),))

    do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _method_not_allowed  # noqa: N815

    # ---- GET
    def do_GET(self) -> None:  # noqa: N802
        srv = self.server
        srv.count("requests")
        if len(self.path) > MAX_PATH_LEN:
            return self._respond_error(414, "uri_too_long", "URL が長すぎます")
        if not self.path.startswith("/") or self.path.startswith("//"):
            return self._respond_error(400, "bad_request", "パスの形が不正です")
        try:
            parts = urlsplit(self.path)
        except ValueError:
            return self._respond_error(400, "bad_request", "URL を読めません")
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return self._respond_error(400, "bad_request", "Host ヘッダが 1 つ必要です")
        if not srv.guard.host_ok(hosts[0]):
            srv.count("rejected_host")
            return self._respond_error(403, "bad_host", "この Host は許可されていません")
        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1 or not srv.guard.origin_ok(origins[0] if origins else None):
            srv.count("rejected_origin")
            return self._respond_error(403, "bad_origin", "この Origin は許可されていません")
        if self.headers.get("Content-Length", "0").strip() not in ("0", "") or "Transfer-Encoding" in self.headers:
            return self._respond_error(400, "bad_request", "GET に本文は付けられません")
        if parts.path == "/healthz":
            return self._send(200, b'{"ok":true}')
        if srv.ui is not None and (asset := srv.ui.get(parts.path)) is not None:
            return self._send_asset(asset)  # ページ(HTML / CSS / JS)。データは含まない(トークンは要らない)
        if parts.path == WS_PATH:
            return self._websocket()
        if not srv.auth.verify(bearer_token(self.headers.get("Authorization"))):
            srv.unauthorized()
            return self._respond_error(401, "unauthorized", "トークンが必要です(Authorization: Bearer <token>)", (("WWW-Authenticate", "Bearer"),))
        try:
            status, body = dispatch(srv.ctx, parts.path, parts.query)
        except ApiHttpError as exc:
            return self._respond_error(exc.status, exc.code, exc.message)
        except Exception:  # noqa: BLE001 - 内部の詳細は返さない(ログにだけ残す)
            log.exception("API の処理で想定外のエラー")
            return self._respond_error(500, "internal_error", "内部エラー")
        self._send(status, body)

    # ---- WebSocket
    def _websocket(self) -> None:
        srv = self.server
        h = self.headers
        upgrade = {t.strip().lower() for t in (h.get("Upgrade") or "").split(",")}
        connection = {t.strip().lower() for t in (h.get("Connection") or "").split(",")}
        if "websocket" not in upgrade or "upgrade" not in connection:
            return self._respond_error(426, "upgrade_required", "WebSocket の接続(Upgrade)が必要です", (("Upgrade", "websocket"),))
        if h.get("Sec-WebSocket-Version") != "13":
            return self._respond_error(426, "bad_version", "WebSocket のバージョンは 13 です", (("Sec-WebSocket-Version", "13"),))
        key = h.get("Sec-WebSocket-Key")
        if not wsproto.valid_client_key(key):
            return self._respond_error(400, "bad_request", "Sec-WebSocket-Key が不正です")
        header_token = h.get("Authorization")
        authed = False
        if header_token is not None:  # ヘッダで認証できる(ブラウザ以外)。付けたなら、正しくなければ接続させない
            if not srv.auth.verify(bearer_token(header_token)):
                srv.unauthorized()
                return self._respond_error(401, "unauthorized", "トークンが違います", (("WWW-Authenticate", "Bearer"),))
            authed = True
        if not srv.ws_slots.acquire(blocking=False):
            srv.count("ws_rejected_full")
            return self._respond_error(503, "too_many_clients", "WebSocket の同時接続数の上限です")
        try:
            assert key is not None
            self.close_connection = True
            self.wfile.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                              f"Sec-WebSocket-Accept: {wsproto.accept_key(key)}\r\n\r\n").encode("ascii"))
            self.wfile.flush()
        except OSError:
            srv.ws_slots.release()
            return
        try:
            _WsSession(self.connection, srv, authed).run()
        finally:
            srv.ws_slots.release()


class _WsSession:
    """WebSocket 1 本。handler のスレッドが「送る側」、別スレッドが「受ける側」。"""

    def __init__(self, sock: socket.socket, srv: ApiHttpServer, authed: bool) -> None:
        self.sock, self.srv, self.cfg = sock, srv, srv.cfg
        self.authed = threading.Event()
        if authed:
            self.authed.set()
        self.dead = threading.Event()
        self._send_lock = threading.Lock()
        self._close_sent = False
        self._start = time.monotonic()
        self._last_rx = self._start
        self._reader_error: str | None = None
        sock.settimeout(self.cfg.ws_send_timeout_s)

    # ---- 送信(どちらのスレッドからでも)
    def _send_raw(self, data: bytes) -> bool:
        with self._send_lock:
            if self._close_sent:
                return False
            try:
                self.sock.sendall(data)
                return True
            except TimeoutError:
                self.srv.count("ws_slow_dropped")
            except OSError:
                pass
            self.dead.set()
            return False

    def _send_json(self, obj: dict[str, Any]) -> bool:
        return self._send_raw(wsproto.encode_frame(wsproto.OP_TEXT, dumps(obj)))

    def _close(self, code: int, reason: str = "") -> None:
        with self._send_lock:
            if not self._close_sent:
                self._close_sent = True
                try:
                    self.sock.sendall(wsproto.encode_close(code, reason))
                except OSError:
                    pass
        self.dead.set()

    # ---- 本体
    def run(self) -> None:
        srv = self.srv
        srv.ws_open(+1)
        reader = threading.Thread(target=self._read_loop, name="netsentinel-ws-reader", daemon=True)
        try:
            self._send_json({"type": "hello", "version": 1, "auth_required": not self.authed.is_set(), "message": "最新のスナップショットを約 1 秒ごとに送ります"})
            reader.start()
            self._write_loop()
        finally:
            self.dead.set()
            if not self._close_sent:
                self._close(wsproto.CLOSE_GOING_AWAY if srv.stopping.is_set() else wsproto.CLOSE_NORMAL)
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            reader.join(timeout=2.0)
            srv.ws_open(-1)

    def _write_loop(self) -> None:
        seq = 0
        ping_every = max(1.0, self.cfg.ws_idle_timeout_s / 3)
        next_ping = time.monotonic() + ping_every
        while not self.dead.is_set():
            if self.srv.stopping.is_set():
                self._close(wsproto.CLOSE_GOING_AWAY, "サーバを止めます")
                return
            now = time.monotonic()
            if not self.authed.is_set() and now - self._start > self.cfg.ws_auth_timeout_s:
                self._close(wsproto.CLOSE_UNAUTHORIZED, "認証の時間切れ")
                return
            if now - self._last_rx > self.cfg.ws_idle_timeout_s:
                self.srv.count("ws_idle_dropped")
                self._close(wsproto.CLOSE_GOING_AWAY, "応答がありません")
                return
            if now >= next_ping:
                next_ping = now + ping_every
                self._send_raw(wsproto.encode_frame(wsproto.OP_PING, b"ns"))
            if self.authed.is_set():
                item = self.srv.ctx.hub.wait_newer(seq, 0.25)
                if item is not None:
                    seq = item[0]
                    self._send_raw(wsproto.encode_frame(wsproto.OP_TEXT, item[1]))
            else:
                self.dead.wait(0.05)

    def _read_loop(self) -> None:
        reader = wsproto.FrameReader(WS_MAX_MESSAGE)
        window_start, in_window = time.monotonic(), 0
        try:
            while not self.dead.is_set():
                ready, _, _ = select.select([self.sock], [], [], 0.25)
                if not ready:
                    continue
                try:
                    data = self.sock.recv(4096)
                except (TimeoutError, BlockingIOError):
                    continue
                if not data:
                    self.dead.set()
                    return
                self._last_rx = time.monotonic()
                for event in reader.feed(data):
                    now = time.monotonic()
                    if now - window_start >= 1.0:
                        window_start, in_window = now, 0
                    in_window += 1
                    if in_window > WS_MAX_MSGS_PER_S:
                        self._close(wsproto.CLOSE_POLICY, "メッセージが多すぎます")
                        return
                    if not self._handle(event):
                        return
        except wsproto.WsProtocolError as exc:
            self.srv.count("ws_protocol_errors")
            self._close(exc.code, exc.reason)
        except OSError:
            self.dead.set()

    def _handle(self, ev: wsproto.WsEvent) -> bool:
        """イベント 1 つを処理する。続けてよければ True。"""
        if ev.kind == "pong":
            return True
        if ev.kind == "ping":
            self._send_raw(wsproto.encode_frame(wsproto.OP_PONG, ev.payload))
            return True
        if ev.kind == "close":
            self._close(ev.code if ev.code != 1005 else wsproto.CLOSE_NORMAL)
            return False
        try:
            msg = json.loads(ev.text)
        except ValueError:
            msg = None
        kind = msg.get("type") if isinstance(msg, dict) else None
        if kind == "auth":
            token = msg.get("token") if isinstance(msg, dict) else None
            if self.authed.is_set() or (isinstance(token, str) and self.srv.auth.verify(token)):
                self.authed.set()
                self._send_json({"type": "auth_ok"})
                return True
            self.srv.unauthorized()
            self._send_json({"type": "error", "code": "unauthorized"})
            self._close(wsproto.CLOSE_UNAUTHORIZED, "トークンが違います")
            return False
        if not self.authed.is_set():
            self._close(wsproto.CLOSE_UNAUTHORIZED, "先に認証してください")
            return False
        if kind == "ping":
            self._send_json({"type": "pong"})
            return True
        self._send_json({"type": "error", "code": "bad_message"})
        self._close(wsproto.CLOSE_POLICY, "不明なメッセージです")
        return False


class ApiHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, cfg: ApiSection, ctx: ApiContext, token: str) -> None:
        self.cfg, self.ctx = cfg, ctx
        self.auth = TokenAuth(token)
        self.ui = UiAssets.load() if cfg.ui else None
        self.address_family = socket.AF_INET6 if ":" in cfg.host else socket.AF_INET
        super().__init__((cfg.host, cfg.port), _Handler)
        self.guard = Guard(cfg.host, self.server_address[1], cfg.allowed_origins)
        self.stopping = threading.Event()
        self.ws_slots = threading.BoundedSemaphore(cfg.max_ws_clients)
        self._stats: Counter[str] = Counter()
        self._stats_lock = threading.Lock()
        self._conns = 0
        self._conn_cond = threading.Condition()
        self._ws_open = 0
        self._last_unauth_log = 0.0
        self._unauth_since_log = 0

    # ---- 数える
    def count(self, name: str) -> None:
        with self._stats_lock:
            self._stats[name] += 1

    def ws_open(self, delta: int) -> None:
        with self._stats_lock:
            self._ws_open += delta
            if delta > 0:
                self._stats["ws_total"] += 1

    def unauthorized(self) -> None:
        """認証の失敗を数え、ログには間引いて出す(トークンの値は出さない。ログを埋められないように 10 秒に 1 回)。"""
        with self._stats_lock:
            self._stats["unauthorized"] += 1
            self._unauth_since_log += 1
            now = time.monotonic()
            if now - self._last_unauth_log < 10.0:
                return
            n, self._unauth_since_log, self._last_unauth_log = self._unauth_since_log, 0, now
        log.warning("API の認証に失敗しました(%d 回)", n)

    def stats(self) -> dict[str, Any]:
        with self._stats_lock:
            s = dict(self._stats)
            ws_open = self._ws_open
        keys = ("requests", "unauthorized", "rejected_host", "rejected_origin", "method_not_allowed", "request_too_large", "conn_rejected",
                "ws_total", "ws_rejected_full", "ws_slow_dropped", "ws_idle_dropped", "ws_protocol_errors")
        return {**{k: s.get(k, 0) for k in keys}, "ws_open": ws_open}

    # ---- 接続の管理
    def verify_request(self, request: Any, client_address: Any) -> bool:
        host = client_address[0]
        if not (host.startswith("127.") or host == "::1"):  # 多重の防御: ループバックに bind しているので、通常は起きない
            self.count("conn_rejected")
            return False
        return True

    def process_request(self, request: Any, client_address: Any) -> None:
        with self._conn_cond:
            full = self._conns >= self.cfg.max_connections
            if not full:
                self._conns += 1
        if full:
            self.count("conn_rejected")
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._conn_cond:
                self._conns -= 1
                self._conn_cond.notify_all()

    def wait_idle(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        with self._conn_cond:
            while self._conns > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._conn_cond.wait(remaining)
        return True

    def handle_error(self, request: Any, client_address: Any) -> None:
        log.debug("接続の処理で例外(相手が切った・不正な入力など)", exc_info=True)


class ApiServer:
    """起動と停止の入口。`start()` で bind して別スレッドで待ち受ける。"""

    def __init__(self, cfg: ApiSection, ctx: ApiContext, token: str) -> None:
        self.cfg, self.ctx, self._token = cfg, ctx, token
        self._httpd: ApiHttpServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        assert self._httpd is not None, "start() の前です"
        return self.cfg.host, self._httpd.server_address[1]

    def start(self) -> tuple[str, int]:
        try:
            httpd = ApiHttpServer(self.cfg, self.ctx, self._token)
        except OSError as exc:
            raise ApiError(f"API を {self.cfg.host}:{self.cfg.port} で待ち受けられません: {exc.strerror or exc}") from exc
        self._httpd = httpd
        self.ctx.api_stats = httpd.stats
        self._thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.2}, name="netsentinel-api", daemon=True)
        self._thread.start()
        log.info("API を開始しました: http://%s/", ("[%s]:%d" if ":" in self.cfg.host else "%s:%d") % self.address)
        return self.address

    def stats(self) -> dict[str, Any]:
        return self._httpd.stats() if self._httpd else {}

    def close(self, timeout: float = 3.0) -> None:
        httpd = self._httpd
        if httpd is None:
            return
        self._httpd = None
        httpd.stopping.set()  # WebSocket の送信側が、close フレーム(1001)を送って終わる
        httpd.shutdown()
        httpd.server_close()
        if not httpd.wait_idle(timeout):
            log.warning("API の接続が %.1f 秒以内に終わりませんでした(閉じます)", timeout)
        if self._thread is not None:
            self._thread.join(timeout=timeout)
