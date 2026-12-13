"""responder のサーバ: 要求の検証(Handler)と、ソケットの受け付け(ResponderServer)。

responder は core を信用しない。core が乗っ取られても、次の範囲を超えられない:
  * 遮断できるのは単一の IP アドレスだけ。自分・ゲートウェイ・DNS・保護指定・特殊アドレスは、responder 自身が(core とは別に)拒否する。
  * 期限は --max-ttl まで(超える要求は、丸めずに拒否する)。同時の件数は --max-entries、1 分あたりの追加は --max-new-per-min まで。
  * 操作するのは専用テーブルだけ(backend)。接続できるのは、許可した uid だけ(SO_PEERCRED)。
すべての操作(拒否も)は、監査ログ(logger `netsentinel.responder.audit`、JSON 1 行)に残る。
"""

from __future__ import annotations

import collections
import json
import logging
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from netsentinel.core.errors import IpcError
from netsentinel.core.models.response import normalize_addr
from netsentinel.ipc.sockets import bind_listener, peer_credentials
from netsentinel.response import protocol as proto
from netsentinel.response.protocol import Cmd, ErrorCode, RequestError
from netsentinel.response.safety import HostFacts, IPNetwork, read_host_facts, refusal_reason
from netsentinel.responder.backend import BackendError, FirewallBackend

log = logging.getLogger("netsentinel.responder")
audit_log = logging.getLogger("netsentinel.responder.audit")

MAX_CONNECTIONS = 4
IDLE_TIMEOUT_S = 60.0


@dataclass(frozen=True, slots=True)
class ResponderConfig:
    socket_path: Path
    allowed_uids: frozenset[int]
    protect: tuple[IPNetwork, ...] = ()
    max_ttl_s: int = 86400
    max_entries: int = 256
    max_new_per_min: int = 10
    socket_uid: int | None = None
    socket_gid: int | None = None
    facts_ttl_s: float = 10.0  # OS の事実(自分・ゲートウェイ・DNS)を読み直す間隔

    def __post_init__(self) -> None:
        if not self.allowed_uids:
            raise ValueError("allowed_uids が空です(接続してよい uid を明示してください)")
        if not 1 <= self.max_ttl_s <= proto.MAX_TTL_S:
            raise ValueError("max_ttl_s は 1 秒〜7 日")
        if not 1 <= self.max_entries <= 4096 or not 1 <= self.max_new_per_min <= 600:
            raise ValueError("max_entries は 1〜4096、max_new_per_min は 1〜600")


class Handler:
    """要求 1 件を処理して、応答のバイト列を返す(ソケットを知らない: 単体でテストできる)。"""

    def __init__(self, config: ResponderConfig, backend: FirewallBackend, *, clock: Callable[[], float] = time.monotonic,
                 facts: Callable[[], HostFacts] = read_host_facts) -> None:
        self._cfg = config
        self._backend = backend
        self._clock = clock
        self._facts_fn = facts
        self._lock = threading.Lock()
        self._recent: collections.deque[float] = collections.deque()  # block 要求の時刻(直近 60 秒)
        self._facts: HostFacts | None = None
        self._facts_at = -1e18
        self._started = time.time_ns()
        self.counters = collections.Counter()

    # ---- 事実(自分・ゲートウェイ・DNS)
    def _protected(self) -> tuple[IPNetwork, ...]:
        now = self._clock()
        if self._facts is None or now - self._facts_at >= self._cfg.facts_ttl_s:
            self._facts = self._facts_fn()
            self._facts_at = now
        return (*self._cfg.protect, *self._facts.protected())

    def _audit(self, event: str, peer: tuple[int, int] | None, **detail: Any) -> None:
        rec = {"event": event, "peer_pid": peer[0] if peer else None, "peer_uid": peer[1] if peer else None, **detail}
        audit_log.info(json.dumps(rec, ensure_ascii=False, sort_keys=True))

    # ---- 入口
    def handle(self, data: bytes, peer: tuple[int, int] | None = None) -> bytes:
        """peer = (pid, uid)。要求を検証して実行し、応答を返す。例外は外に出さない(不正な要求で、プロセスが落ちない)。"""
        try:
            req = proto.decode_request(data)
        except RequestError as exc:
            self.counters["bad_request"] += 1
            return proto.encode_error(exc.request_id, exc.code, exc.message)
        try:
            result = self._dispatch(req, peer)
            return proto.encode_ok(req.id, result)
        except RequestError as exc:
            self.counters[exc.code] += 1
            self._audit("rejected", peer, cmd=req.cmd, code=exc.code, message=exc.message, args=_clip_args(req.args))
            return proto.encode_error(req.id, exc.code, exc.message)
        except BackendError as exc:
            self.counters["backend"] += 1
            self._audit("backend_error", peer, cmd=req.cmd, message=str(exc), args=_clip_args(req.args))
            return proto.encode_error(req.id, ErrorCode.BACKEND, str(exc))
        except Exception as exc:  # noqa: BLE001 - どんな内部エラーでも、サーバは続ける
            log.exception("要求の処理中の内部エラー")
            self.counters["internal"] += 1
            return proto.encode_error(req.id, ErrorCode.INTERNAL, f"内部エラー: {type(exc).__name__}")

    def _dispatch(self, req: proto.Request, peer: tuple[int, int] | None) -> dict[str, Any]:
        if req.cmd == Cmd.PING:
            proto.require_no_args(req.args)
            return {}
        if req.cmd == Cmd.STATUS:
            proto.require_no_args(req.args)
            entries = self._backend.list()
            return {"backend": type(self._backend).__name__, "ready": True, "entries": len(entries), "max_entries": self._cfg.max_entries,
                    "max_ttl_s": self._cfg.max_ttl_s, "protected_count": len(self._protected()), "started_ns": self._started,
                    "counters": dict(self.counters)}
        if req.cmd == Cmd.LIST:
            proto.require_no_args(req.args)
            return {"entries": [{"dir": e.direction, "addr": e.addr, "expires_in_s": e.expires_in_s} for e in self._backend.list()]}
        if req.cmd == Cmd.FLUSH:
            proto.require_no_args(req.args)
            with self._lock:
                n = self._backend.flush()
            self._audit("flush", peer, removed=n)
            return {"removed": n}
        if req.cmd == Cmd.UNBLOCK:
            direction, raw = proto.parse_unblock_args(req.args)
            try:
                addr = normalize_addr(raw)
            except ValueError as exc:
                raise RequestError(ErrorCode.BAD_REQUEST, str(exc)) from None
            with self._lock:
                removed = self._backend.remove(direction, addr)
            self._audit("unblock", peer, dir=direction, addr=addr, removed=removed)
            return {"removed": removed}
        return self._block(proto.parse_block_args(req.args), peer)

    def _block(self, a: proto.BlockArgs, peer: tuple[int, int] | None) -> dict[str, Any]:
        try:
            addr = normalize_addr(a.addr)
        except ValueError as exc:
            raise RequestError(ErrorCode.REFUSED, str(exc)) from None
        why = refusal_reason(addr, self._protected())
        if why is not None:
            raise RequestError(ErrorCode.REFUSED, why)
        if a.ttl_s > self._cfg.max_ttl_s:
            raise RequestError(ErrorCode.REFUSED, f"ttl_s={a.ttl_s} は、responder の上限({self._cfg.max_ttl_s} 秒)を超えています")
        with self._lock:
            now = self._clock()
            while self._recent and now - self._recent[0] >= 60.0:
                self._recent.popleft()
            if len(self._recent) >= self._cfg.max_new_per_min:
                raise RequestError(ErrorCode.LIMIT, f"1 分あたりの追加の上限({self._cfg.max_new_per_min})に達しています。しばらく待ってください")
            entries = self._backend.list()
            exists = any(e.direction == a.direction and e.addr == addr for e in entries)
            if not exists and len(entries) >= self._cfg.max_entries:
                raise RequestError(ErrorCode.LIMIT, f"同時に遮断できる数の上限({self._cfg.max_entries})に達しています")
            self._recent.append(now)
            replaced = self._backend.add(a.direction, addr, a.ttl_s)
        self.counters["blocked"] += 1
        self._audit("block", peer, dir=a.direction, addr=addr, ttl_s=a.ttl_s, reason=a.reason, action_id=a.action_id, replaced=replaced)
        return {"dir": a.direction, "addr": addr, "ttl_s": a.ttl_s, "expires_in_s": a.ttl_s, "replaced": replaced}


def _clip_args(args: dict[str, Any]) -> dict[str, Any]:
    return {str(k)[:40]: (v[:80] if isinstance(v, str) else v if isinstance(v, (int, float, bool)) or v is None else "…") for k, v in list(args.items())[:10]}


class ResponderServer:
    """AF_UNIX SOCK_SEQPACKET の待ち受け。接続ごとにスレッド(最大 MAX_CONNECTIONS)。許可していない uid は、すぐ切る。"""

    def __init__(self, config: ResponderConfig, handler: Handler) -> None:
        self._cfg = config
        self._handler = handler
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._conns: set[socket.socket] = set()
        self._conns_lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self.denied = 0
        self.rejected_busy = 0

    def start(self) -> None:
        self._sock = bind_listener(self._cfg.socket_path, owner_uid=self._cfg.socket_uid, owner_gid=self._cfg.socket_gid, mode=0o660)
        self._sock.settimeout(0.2)
        t = threading.Thread(target=self._accept_loop, name="responder-accept", daemon=True)
        t.start()
        self._threads.append(t)

    def serve_forever(self) -> None:
        self.start()
        while not self._stop.wait(0.2):
            pass
        self.close()

    def shutdown(self) -> None:
        self._stop.set()

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                if self._stop.is_set():
                    return
                time.sleep(0.05)
                continue
            try:
                pid, uid, _gid = peer_credentials(conn)
            except OSError:
                conn.close()
                continue
            if uid not in self._cfg.allowed_uids:
                self.denied += 1
                self._handler._audit("denied_peer", (pid, uid))  # noqa: SLF001
                conn.close()
                continue
            with self._conns_lock:
                if len(self._conns) >= MAX_CONNECTIONS:
                    self.rejected_busy += 1
                    conn.close()
                    continue
                self._conns.add(conn)
            t = threading.Thread(target=self._serve_conn, args=(conn, (pid, uid)), name="responder-conn", daemon=True)
            t.start()

    def _serve_conn(self, conn: socket.socket, peer: tuple[int, int]) -> None:
        conn.settimeout(IDLE_TIMEOUT_S)
        try:
            while not self._stop.is_set():
                try:
                    data = conn.recv(proto.MAX_MESSAGE_BYTES + 1)
                except (TimeoutError, OSError):
                    return
                if not data:
                    return
                try:
                    conn.send(self._handler.handle(data, peer))
                except (OSError, IpcError):
                    return
        finally:
            with self._conns_lock:
                self._conns.discard(conn)
            conn.close()

    def close(self) -> None:
        self._stop.set()
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        with self._conns_lock:
            for c in list(self._conns):
                try:
                    c.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        try:
            self._cfg.socket_path.unlink(missing_ok=True)
        except OSError:
            pass
