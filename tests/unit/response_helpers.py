"""対応(Step 14)のテストの共通部品。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from netsentinel.core.errors import IpcError, ResponderError
from netsentinel.core.models import Alert, Severity
from netsentinel.response import protocol as proto
from netsentinel.response.config import ResponseConfig
from netsentinel.response.safety import HostFacts
from netsentinel.responder.backend import FakeBackend
from netsentinel.responder.server import Handler, ResponderConfig

NS = 1_000_000_000
T0 = 1_700_000_000 * NS

LOCAL = "10.0.0.5"
GATEWAY = "10.0.0.1"
DNS = "10.0.0.53"
FACTS = HostFacts(local=("127.0.0.1", LOCAL, "fd00::5"), gateways=(GATEWAY,), dns=(DNS,))


class Clock:
    """進める時計(秒 / ナノ秒の両方)。"""

    def __init__(self, ns: int = T0) -> None:
        self.ns = ns

    def __call__(self) -> int:
        return self.ns

    def mono(self) -> float:
        return self.ns / NS

    def advance(self, seconds: float) -> None:
        self.ns += int(seconds * NS)


def alert(detector: str = "port_scan", kind: str = "vertical", sev: Severity = Severity.HIGH, src: str = "203.0.113.9", dst: str = LOCAL,
          ts: int = T0, details: dict[str, Any] | None = None, message: str = "m") -> Alert:
    return Alert(ts, detector, kind, sev, src, dst, message, details if details is not None else {})


def responder_handler(clock: Clock | None = None, *, backend: FakeBackend | None = None, protect: tuple = (), max_ttl: int = 86400,
                      max_entries: int = 256, max_new: int = 600, facts: HostFacts = FACTS) -> tuple[Handler, FakeBackend]:
    clock = clock or Clock()
    backend = backend or FakeBackend(clock.mono)
    cfg = ResponderConfig(Path("/nonexistent/r.sock"), frozenset({0}), protect, max_ttl, max_entries, max_new)
    return Handler(cfg, backend, clock=clock.mono, facts=lambda: facts), backend


class HandlerClient:
    """ResponderLike の実装: ソケットを使わず、**本物の Handler**(検証・安全装置・件数の上限)を、規約どおりの JSON で直接呼ぶ。"""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.down = False  # True にすると、接続できない状態(IpcError)
        self._id = 0
        self.log: list[tuple[str, dict[str, Any]]] = []

    def _call(self, cmd: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.down:
            raise IpcError("responder に接続できません(テスト)")
        self._id += 1
        self.log.append((cmd, dict(args or {})))
        resp = proto.decode_response(self.handler.handle(proto.encode_request(self._id, cmd, args), (1, 0)))
        if not resp.ok:
            raise ResponderError(resp.error_code or "", resp.error_message or "")
        return resp.result or {}

    def ping(self) -> None:
        self._call("ping")

    def status(self) -> dict[str, Any]:
        return self._call("status")

    def block(self, direction: str, addr: str, ttl_s: int, reason: str = "", action_id: int = 0) -> dict[str, Any]:
        args: dict[str, Any] = {"dir": direction, "addr": addr, "ttl_s": ttl_s, "reason": reason[:200]}
        if action_id:
            args["action_id"] = action_id
        return self._call("block", args)

    def unblock(self, direction: str, addr: str) -> bool:
        return bool(self._call("unblock", {"dir": direction, "addr": addr})["removed"])

    def entries(self) -> list[dict[str, Any]]:
        return self._call("list")["entries"]

    def flush(self) -> int:
        return int(self._call("flush")["removed"])

    def close(self) -> None:
        pass

    def calls(self, cmd: str) -> list[dict[str, Any]]:
        return [a for c, a in self.log if c == cmd]


def cfg(**kw: Any) -> ResponseConfig:
    kw.setdefault("mode", "approve")
    return ResponseConfig(**kw)
