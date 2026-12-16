"""agent 側の IPC サーバ: control(要求/応答)と data(フレームのバッチ送信)。

構成(スレッド)
  control スレッド : control ソケットを accept し、要求を1件ずつ処理する(接続は同時に1つ)。
  data スレッド    : data ソケットの accept だけ行う(core が接続してくる)。
  capture スレッド : engine.recv() → 有限長キュー。送信で止まらない。溢れたら捨てて数える。
  sender スレッド  : キュー → バッチ化 → data ソケットへ送信。詰まったらバッチごと捨てて数える。
  (capture と sender は start のたびに作られ、stop で終わる)

取りこぼしの会計(設計 v0.2 の 2.3)
  各カウンタは「書き込むスレッドを1つに限る」ので、ロックなしで正確に数えられる。
    capture スレッド: frames_captured, queue_drops, kernel_drops(エンジンから取った値)
    sender スレッド : frames_sent, send_drops, batches_sent, batches_dropped
  保存則:  frames_captured == frames_sent + queue_drops + send_drops (+ まだキューにある分)
  batch_seq は、組み立てたバッチ全部(捨てたものも)に振る。core は連番の飛びで「届かなかった
  バッチ」を検知でき、同時にヘッダの agent_drops で「何フレーム落ちたか」を知れる。

安全側に倒す方針
  * control の接続が切れたら、キャプチャを止める(core が落ちたまま通信を取り続けない)。
  * data の接続が切れたら、キャプチャを止める。
  * 接続元は、ファイルの権限に加えて SO_PEERCRED(uid)で確認する。
  * 許可するインターフェース・snaplen の上限は agent の設定で決まり、core は超えられない。

エンジンの生成とインターフェース一覧の取得は外から注入される(このモジュールは capture に
依存しない)。テストでは偽エンジンを注入して、特権なしで全体を検証する。
"""

from __future__ import annotations

import errno
import collections
import logging
import queue
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path
from typing import Any

from netsentinel.core.errors import (
    AgentError,
    CaptureError,
    CapturePermissionError,
    FilterError,
    IpcError,
)
from netsentinel.core.interfaces import CaptureEngine
from netsentinel.core.models import FrameBatch, InterfaceInfo, RawFrame
from netsentinel.ipc import control as ctl
from netsentinel.ipc.control import AgentStatus, Command, ErrorCode
from netsentinel.ipc.sockets import bind_listener, peer_credentials
from netsentinel.ipc.wire import FRAME_HEADER, HEADER, encode_batch

log = logging.getLogger(__name__)

EngineFactory = Callable[[str, int, str | None], CaptureEngine]
"""(インターフェース名, snaplen, フィルタ式) → まだ open されていないエンジン。"""
InterfaceLister = Callable[[], list[InterfaceInfo]]

STATS_INTERVAL_S = 0.25  # capture スレッドがカーネルの統計を取り込む間隔
HEARTBEAT_S = 0.5  # 通信が途切れても、取りこぼしの増加はこの間隔までに core へ伝える
FINAL_BATCH_WAIT_S = 1.0  # 最終バッチ(最終カウンタ)を、バッファが詰まっていても待って送る最大時間
JOIN_TIMEOUT_S = 5.0
MAX_BATCH_BYTES_LIMIT = 128 * 1024  # AF_UNIX の送信バッファ(既定 約208KiB)に収める上限


@dataclass(frozen=True, slots=True)
class AgentConfig:
    run_dir: Path
    allowed_interfaces: frozenset[str]  # 空は不可(最小権限: 明示的に許可したものだけ)
    allowed_uids: frozenset[int]  # control / data に接続してよい uid
    default_snaplen: int = 256
    max_snaplen: int = 2048
    queue_frames: int = 8192  # capture → sender 間のキュー(フレーム数)
    ring_mb: int = 16  # mmap 受信リングの大きさ(MiB)。0 で無効。agent/app.py の make_engine が使う
    batch_max_bytes: int = 64 * 1024
    batch_max_frames: int = 1024
    batch_max_delay_s: float = 0.005
    socket_uid: int | None = None  # ソケットファイルの所有者(root で動かす開発時に、開発者へ渡す)
    socket_gid: int | None = None
    data_wait_s: float = 2.0  # start が data 接続を待つ時間
    poll_interval_s: float = 0.2  # 停止要求・終了要求の確認間隔(停止にかかる最大時間の目安)

    def __post_init__(self) -> None:
        if not self.allowed_interfaces:
            raise ValueError("allowed_interfaces が空です(許可するインターフェースを明示してください)")
        if not self.allowed_uids:
            raise ValueError("allowed_uids が空です")
        if not 14 <= self.default_snaplen <= self.max_snaplen <= 65535:
            raise ValueError("snaplen の設定は 14 <= default <= max <= 65535 でなければなりません")
        if self.queue_frames < 1 or self.batch_max_frames < 1:
            raise ValueError("queue_frames / batch_max_frames は 1 以上")
        if not 0 <= self.ring_mb <= 1024:
            raise ValueError("ring_mb は 0〜1024")
        if not 1024 <= self.batch_max_bytes <= MAX_BATCH_BYTES_LIMIT:
            raise ValueError(f"batch_max_bytes は 1024〜{MAX_BATCH_BYTES_LIMIT}")
        if self.batch_max_delay_s < 0 or self.poll_interval_s <= 0 or self.data_wait_s < 0:
            raise ValueError("時間の設定が不正です")

    @property
    def control_path(self) -> Path:
        return self.run_dir / ctl.CONTROL_SOCKET

    @property
    def data_path(self) -> Path:
        return self.run_dir / ctl.DATA_SOCKET


# ============================ data チャネル ============================


class _SendResult(Enum):
    SENT = auto()
    WOULD_BLOCK = auto()  # core が読むのに追いついていない(バッファが満杯)
    TOO_BIG = auto()  # 1メッセージが送信バッファに収まらない
    DISCONNECTED = auto()  # 接続がない、または切れた


class _DataChannel:
    """core が接続してくる data ソケットの接続(最新の1本)。複数スレッドから使われる。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._conn: socket.socket | None = None

    def replace(self, conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
        except OSError:
            pass
        with self._lock:
            old, self._conn = self._conn, conn
        if old is not None:
            old.close()

    def alive(self) -> bool:
        """接続が生きているか。core は data で何も送ってこないので、読めれば EOF(切断)。"""
        with self._lock:
            conn = self._conn
            if conn is None:
                return False
            try:
                if conn.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b"":
                    self._drop_locked()
                    return False
            except BlockingIOError:
                return True
            except OSError:
                self._drop_locked()
                return False
            return True  # 想定外のデータが来ていても、接続自体は生きている

    def wait_connected(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            if self.alive():
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)

    def send(self, data: bytes) -> _SendResult:
        with self._lock:
            conn = self._conn
            if conn is None:
                return _SendResult.DISCONNECTED
            try:
                conn.send(data, socket.MSG_DONTWAIT)
                return _SendResult.SENT
            except BlockingIOError:
                return _SendResult.WOULD_BLOCK
            except OSError as exc:
                if exc.errno == errno.EMSGSIZE:
                    return _SendResult.TOO_BIG
                self._drop_locked()
                return _SendResult.DISCONNECTED

    def close(self) -> None:
        with self._lock:
            self._drop_locked()

    def _drop_locked(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()


# ============================ キャプチャのセッション ============================


class _Handoff:
    """capture スレッド → sender スレッドの、1 対 1 の受け渡し口(上限つき)。

    queue.Queue はフレームごとに lock を 2 回取り、両スレッドが GIL を奪い合う負荷の高い場面でそれが効いてくる。
    deque.append / popleft は GIL の下で原子的なので lock が要らない。待つ必要があるとき(空)だけ Event で眠る。
    生産者と消費者は、それぞれ 1 スレッドだけ(複数だと、上限の検査が競合する)。
    """

    def __init__(self, maxsize: int) -> None:
        self._items: collections.deque[RawFrame] = collections.deque()
        self._max = maxsize
        self._wake = threading.Event()
        self._sleeping = False

    def put_nowait(self, frame: RawFrame) -> None:
        if len(self._items) >= self._max:
            raise queue.Full
        self._items.append(frame)
        if self._sleeping:
            self._wake.set()

    def get_nowait(self) -> RawFrame:
        try:
            return self._items.popleft()
        except IndexError:
            raise queue.Empty from None

    def get(self, timeout: float) -> RawFrame:
        try:
            return self._items.popleft()
        except IndexError:
            pass
        # 眠る前に「眠る」と宣言し、そのあともう一度見る(宣言と append の間に入ったものを取りこぼさない)
        self._sleeping = True
        self._wake.clear()
        try:
            try:
                return self._items.popleft()
            except IndexError:
                pass
            self._wake.wait(timeout)
            try:
                return self._items.popleft()
            except IndexError:
                raise queue.Empty from None
        finally:
            self._sleeping = False

    def qsize(self) -> int:
        return len(self._items)


class _Session:
    """start から stop までの1回分。capture / sender の2スレッドとキューを持つ。"""

    def __init__(
        self,
        *,
        engine: CaptureEngine,
        iface: str,
        snaplen: int,
        bpf_filter: str | None,
        config: AgentConfig,
        data: _DataChannel,
    ) -> None:
        self.iface, self.snaplen, self.bpf_filter = iface, snaplen, bpf_filter
        self._engine, self._cfg, self._data = engine, config, data
        self._queue = _Handoff(config.queue_frames)
        self._stop = threading.Event()
        self._recv_done = threading.Event()
        self.stop_reason: str | None = None
        # --- 単一書き込みスレッドのカウンタ ---
        self.frames_captured = 0  # capture
        self.queue_drops = 0  # capture
        self.kernel_drops = 0  # capture
        self.frames_sent = 0  # sender
        self.batches_sent = 0  # sender
        self.batches_dropped = 0  # sender
        self.send_drops = 0  # sender
        self._seq = 0  # sender
        self._threads = [
            threading.Thread(target=self._capture_loop, name=f"capture-{iface}", daemon=True),
            threading.Thread(target=self._sender_loop, name=f"sender-{iface}", daemon=True),
        ]

    @property
    def agent_drops(self) -> int:
        return self.queue_drops + self.send_drops

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def start(self) -> None:
        for thread in self._threads:
            thread.start()

    def request_stop(self, reason: str) -> None:
        if self.stop_reason is None:
            self.stop_reason = reason
        self._stop.set()

    def stop(self, reason: str) -> None:
        """停止して、スレッドの終了を待つ。キューに残ったフレームは送り切ってから終わる。"""
        self.request_stop(reason)
        for thread in self._threads:
            thread.join(JOIN_TIMEOUT_S)
            if thread.is_alive():
                log.error("スレッドが %s 秒以内に終了しませんでした: %s", JOIN_TIMEOUT_S, thread.name)

    def status(self, *, data_connected: bool) -> AgentStatus:
        return AgentStatus(
            state="idle" if self.stopped else "capturing",
            iface=self.iface, snaplen=self.snaplen, bpf_filter=self.bpf_filter,
            frames_captured=self.frames_captured, frames_sent=self.frames_sent,
            batches_sent=self.batches_sent, batches_dropped=self.batches_dropped,
            kernel_drops=self.kernel_drops, agent_drops=self.agent_drops,
            queue_depth=self._queue.qsize(), data_connected=data_connected,
            stop_reason=self.stop_reason,
        )

    # --- capture スレッド -------------------------------------------------

    def _capture_loop(self) -> None:
        engine = self._engine
        last_stats = 0.0
        try:
            while not self._stop.is_set():
                frame = engine.recv(timeout=self._cfg.poll_interval_s)
                if frame is not None:
                    self.frames_captured += 1
                    try:
                        self._queue.put_nowait(frame)  # 絶対に待たない。溢れたら捨てて数える
                    except queue.Full:
                        self.queue_drops += 1
                now = time.monotonic()
                if now - last_stats >= STATS_INTERVAL_S:
                    self.kernel_drops = engine.stats().kernel_drops
                    last_stats = now
        except CaptureError as exc:
            log.error("キャプチャに失敗しました: %s", exc)
            self.request_stop(f"capture_error: {exc}")
        except Exception:
            log.exception("capture スレッドで想定外の例外")
            self.request_stop("internal_error")
        finally:
            try:
                engine.close()
                self.kernel_drops = engine.stats().kernel_drops  # 最終値(close 時に取り込み済み)
            except Exception:
                log.exception("エンジンの終了処理に失敗しました")
            self._recv_done.set()  # sender はこれを見て、キューを空にしたら終わる

    # --- sender スレッド --------------------------------------------------

    def _sender_loop(self) -> None:
        cfg = self._cfg
        last_counters = (0, 0)
        last_send = time.monotonic()
        try:
            while True:
                try:
                    first = self._queue.get(timeout=cfg.poll_interval_s)
                except queue.Empty:
                    if self._recv_done.is_set():
                        break
                    counters = (self.kernel_drops, self.agent_drops)
                    if counters != last_counters and time.monotonic() - last_send >= HEARTBEAT_S:
                        self._send_batch([])  # 通信がなくても、取りこぼしの増加は伝える
                        last_counters, last_send = counters, time.monotonic()
                    continue

                frames = [first]
                size = HEADER.size + FRAME_HEADER.size + len(first.data)
                deadline = time.monotonic() + cfg.batch_max_delay_s
                while len(frames) < cfg.batch_max_frames and size < cfg.batch_max_bytes:
                    try:
                        frame = self._queue.get_nowait()
                    except queue.Empty:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        try:
                            frame = self._queue.get(timeout=remaining)
                        except queue.Empty:
                            break
                    frames.append(frame)
                    size += FRAME_HEADER.size + len(frame.data)
                self._send_batch(frames)
                last_counters, last_send = (self.kernel_drops, self.agent_drops), time.monotonic()

            # 最後に、最終のカウンタだけを載せた空バッチを送る。取りこぼしの最終値が core に
            # 届かないと会計が合わなくなるので、バッファが詰まっていても少し待って送る
            self._send_batch([], retry_for=FINAL_BATCH_WAIT_S)
        except Exception:
            log.exception("sender スレッドで想定外の例外")
            self.request_stop("internal_error")

    def _send_batch(self, frames: list[RawFrame], *, retry_for: float = 0.0) -> None:
        seq = self._seq
        self._seq += 1  # 捨てるバッチにも連番を振る(core が飛びで検知できるように)
        batch = FrameBatch(
            batch_seq=seq, kernel_drops=self.kernel_drops, agent_drops=self.agent_drops,
            frames=tuple(frames),
        )
        payload = encode_batch(batch)
        deadline = time.monotonic() + retry_for
        while True:
            result = self._data.send(payload)
            if result is not _SendResult.WOULD_BLOCK or time.monotonic() >= deadline:
                break
            time.sleep(0.005)  # 通常のバッチは待たない(retry_for=0)。待つのは最終バッチだけ
        if result is _SendResult.SENT:
            self.frames_sent += len(frames)
            self.batches_sent += 1
            return
        self.send_drops += len(frames)
        self.batches_dropped += 1
        if result is _SendResult.DISCONNECTED:
            self.request_stop("data_peer_closed")
        elif result is _SendResult.TOO_BIG:
            log.error("バッチが送信バッファに収まりません(%d バイト)。batch_max_bytes を見直してください",
                      len(payload))


# ============================ サーバ ============================


class AgentServer:
    """agent の IPC サーバ本体。

    使い方:  server.start() で背景スレッドを起動(ブロックしない) → server.close() で終了。
            または server.serve_forever()(シグナルなどで shutdown() されるまでブロック)。
    """

    def __init__(
        self,
        config: AgentConfig,
        *,
        engine_factory: EngineFactory,
        interface_lister: InterfaceLister,
    ) -> None:
        self._cfg = config
        self._engine_factory = engine_factory
        self._lister = interface_lister
        self._shutdown = threading.Event()
        self._data = _DataChannel()
        self._control_listener: socket.socket | None = None
        self._data_listener: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._session: _Session | None = None  # control スレッドだけが触る(終了処理を除く)
        self._last_status: AgentStatus | None = None
        self._started = False
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            Command.PING: self._cmd_ping,
            Command.LIST_INTERFACES: self._cmd_list_interfaces,
            Command.START: self._cmd_start,
            Command.STOP: self._cmd_stop,
            Command.STATUS: self._cmd_status,
        }

    @property
    def config(self) -> AgentConfig:
        return self._cfg

    # --- ライフサイクル -----------------------------------------------------

    def start(self) -> None:
        if self._started:
            raise IpcError("すでに start されています")
        self._started = True
        cfg = self._cfg
        try:
            self._control_listener = bind_listener(
                cfg.control_path, owner_uid=cfg.socket_uid, owner_gid=cfg.socket_gid)
            self._data_listener = bind_listener(
                cfg.data_path, owner_uid=cfg.socket_uid, owner_gid=cfg.socket_gid)
        except Exception:
            self._close_listeners()
            raise
        for target, name in ((self._control_loop, "control"), (self._data_accept_loop, "data-accept")):
            thread = threading.Thread(target=target, name=name, daemon=True)
            thread.start()
            self._threads.append(thread)
        log.info("agent を開始しました: run_dir=%s allowed=%s", cfg.run_dir, sorted(cfg.allowed_interfaces))

    def serve_forever(self) -> None:
        self.start()
        try:
            while not self._shutdown.wait(0.5):
                pass
        finally:
            self.close()

    def shutdown(self) -> None:
        """終了を要求する(シグナルハンドラから呼んでよい)。"""
        self._shutdown.set()

    def close(self) -> None:
        self._shutdown.set()
        for thread in self._threads:
            thread.join(JOIN_TIMEOUT_S)
        if self._session is not None:
            self._finish_session("shutdown")
        self._data.close()
        self._close_listeners()
        log.info("agent を終了しました")

    def __enter__(self) -> AgentServer:
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _close_listeners(self) -> None:
        for listener, path in ((self._control_listener, self._cfg.control_path),
                               (self._data_listener, self._cfg.data_path)):
            if listener is not None:
                listener.close()
                path.unlink(missing_ok=True)
        self._control_listener = self._data_listener = None

    # --- 接続の受け付け -----------------------------------------------------

    def _peer_allowed(self, conn: socket.socket, channel: str) -> bool:
        try:
            pid, uid, _gid = peer_credentials(conn)
        except OSError as exc:
            log.warning("%s: 接続元を確認できませんでした: %s", channel, exc)
            return False
        if uid not in self._cfg.allowed_uids:
            log.warning("%s: 許可されていない接続を拒否しました (uid=%d pid=%d)", channel, uid, pid)
            return False
        return True

    def _data_accept_loop(self) -> None:
        listener = self._data_listener
        assert listener is not None
        listener.settimeout(self._cfg.poll_interval_s)
        while not self._shutdown.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if self._peer_allowed(conn, "data"):
                self._data.replace(conn)
            else:
                conn.close()

    def _control_loop(self) -> None:
        listener = self._control_listener
        assert listener is not None
        listener.settimeout(self._cfg.poll_interval_s)
        while not self._shutdown.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if not self._peer_allowed(conn, "control"):
                conn.close()
                continue
            try:
                self._serve_control_client(conn)
            except Exception:
                log.exception("control の処理で想定外の例外")
            finally:
                conn.close()
                # core が落ちた/切れたまま通信を取り続けない
                self._finish_session("shutdown" if self._shutdown.is_set() else "control_disconnected")

    def _serve_control_client(self, conn: socket.socket) -> None:
        conn.settimeout(self._cfg.poll_interval_s)
        while not self._shutdown.is_set():
            self._reap_stopped_session()
            try:
                data = conn.recv(ctl.MAX_MESSAGE_BYTES + 1)
            except TimeoutError:
                continue
            except OSError:
                return
            if not data:  # EOF: core が切断した
                return
            try:
                conn.send(self._dispatch(data))
            except OSError:
                return

    # --- コマンド処理 -------------------------------------------------------

    def _dispatch(self, data: bytes) -> bytes:
        try:
            request = ctl.decode_request(data)
        except ctl.RequestError as exc:
            return ctl.encode_error(exc.request_id, exc.code, exc.message)
        try:
            return ctl.encode_ok(request.id, self._handlers[request.cmd](request.args))
        except AgentError as exc:
            return ctl.encode_error(request.id, exc.code, exc.message)
        except Exception:
            log.exception("コマンド %s の処理で想定外の例外", request.cmd)
            return ctl.encode_error(request.id, ErrorCode.INTERNAL, "agent の内部エラー")

    def _cmd_ping(self, args: dict[str, Any]) -> dict[str, Any]:
        ctl.reject_unknown_args(args, set())
        return {}

    def _cmd_list_interfaces(self, args: dict[str, Any]) -> dict[str, Any]:
        ctl.reject_unknown_args(args, set())
        allowed = self._cfg.allowed_interfaces
        return {"interfaces": [ctl.interface_to_dict(i, allowed=i.name in allowed)
                               for i in self._lister()]}

    def _cmd_start(self, args: dict[str, Any]) -> dict[str, Any]:
        ctl.reject_unknown_args(args, {"iface", "snaplen", "bpf_filter"})
        iface = ctl.require_str(args, "iface")
        snaplen = ctl.optional_int(args, "snaplen")
        snaplen = self._cfg.default_snaplen if snaplen is None else snaplen
        bpf_filter = ctl.optional_str(args, "bpf_filter")

        if self._session is not None:
            raise AgentError(ErrorCode.ALREADY_RUNNING, "すでにキャプチャ中です(先に stop してください)")
        if iface not in self._cfg.allowed_interfaces:
            raise AgentError(ErrorCode.NOT_ALLOWED, f"インターフェース '{iface}' は許可されていません")
        if snaplen > self._cfg.max_snaplen:
            raise AgentError(ErrorCode.NOT_ALLOWED,
                             f"snaplen {snaplen} は上限 {self._cfg.max_snaplen} を超えています"
                             "(agent の --max-snaplen を上げるか、core 側の snaplen を下げてください。下げると長い DNS 名などが解析できなくなります)")
        if snaplen < 1:
            raise AgentError(ErrorCode.BAD_REQUEST, "snaplen は 1 以上でなければなりません")
        if not self._data.wait_connected(self._cfg.data_wait_s):
            raise AgentError(ErrorCode.NO_DATA_CLIENT, "data チャネルが接続されていません(先に data へ接続してください)")

        try:
            engine = self._engine_factory(iface, snaplen, bpf_filter)
            engine.open()
        except FilterError as exc:
            raise AgentError(ErrorCode.INVALID_FILTER, str(exc)) from None
        except CapturePermissionError as exc:
            raise AgentError(ErrorCode.PERMISSION_DENIED, str(exc)) from None
        except CaptureError as exc:
            raise AgentError(ErrorCode.CAPTURE_ERROR, str(exc)) from None
        except ValueError as exc:
            raise AgentError(ErrorCode.BAD_REQUEST, str(exc)) from None

        session = _Session(engine=engine, iface=iface, snaplen=snaplen, bpf_filter=bpf_filter,
                           config=self._cfg, data=self._data)
        session.start()
        self._session = session
        self._last_status = None
        log.info("キャプチャを開始しました: iface=%s snaplen=%d filter=%r", iface, snaplen, bpf_filter)
        return {"iface": iface, "snaplen": snaplen, "bpf_filter": bpf_filter}

    def _cmd_stop(self, args: dict[str, Any]) -> dict[str, Any]:
        ctl.reject_unknown_args(args, set())
        return self._finish_session("requested").to_dict()  # 動いていなくても成功(冪等)

    def _cmd_status(self, args: dict[str, Any]) -> dict[str, Any]:
        ctl.reject_unknown_args(args, set())
        return self._current_status().to_dict()

    # --- セッションの管理 ---------------------------------------------------

    def _current_status(self) -> AgentStatus:
        connected = self._data.alive()
        if self._session is not None:
            return self._session.status(data_connected=connected)
        if self._last_status is not None:
            return AgentStatus(**{**self._last_status.to_dict(), "data_connected": connected})
        return AgentStatus(data_connected=connected)

    def _finish_session(self, reason: str) -> AgentStatus:
        """セッションを止めて最終状態を記録する。セッションがなければ直近の状態を返す。"""
        session = self._session
        if session is None:
            return self._current_status()
        session.stop(reason)
        self._last_status = session.status(data_connected=self._data.alive())
        self._session = None
        log.info("キャプチャを停止しました: reason=%s captured=%d sent=%d agent_drops=%d kernel_drops=%d",
                 self._last_status.stop_reason, self._last_status.frames_captured,
                 self._last_status.frames_sent, self._last_status.agent_drops,
                 self._last_status.kernel_drops)
        return self._last_status

    def _reap_stopped_session(self) -> None:
        """エラーで自動停止したセッション(data 切断など)の後始末。"""
        if self._session is not None and self._session.stopped:
            self._finish_session(self._session.stop_reason or "stopped")
