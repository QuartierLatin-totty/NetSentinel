"""responder への接続(core 側)。1 本の接続を、ロックで直列化して使う。切れていたら、1 回だけ張り直して再試行する。

* 接続できない / 切れた / 応答が不正 → IpcError(待てば直るかもしれない)。
* responder が拒否した / 失敗を返した → ResponderError(code つき)。
"""

from __future__ import annotations

import itertools
import socket
import threading
from pathlib import Path
from typing import Any, Protocol

from netsentinel.core.errors import IpcError, ResponderError
from netsentinel.ipc.sockets import connect_seqpacket
from netsentinel.response import protocol as proto


class ResponderLike(Protocol):
    """マネージャが使う responder の窓口。実物は ResponderClient、テストでは偽物。"""

    def ping(self) -> None: ...

    def status(self) -> dict[str, Any]: ...

    def block(self, direction: str, addr: str, ttl_s: int, reason: str = "", action_id: int = 0) -> dict[str, Any]: ...

    def unblock(self, direction: str, addr: str) -> bool: ...

    def entries(self) -> list[dict[str, Any]]: ...

    def flush(self) -> int: ...

    def close(self) -> None: ...


class ResponderClient:
    def __init__(self, path: str | Path, *, timeout_s: float = 3.0) -> None:
        self._path = Path(path)
        self._timeout = timeout_s
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._ids = itertools.count(1)

    def _drop(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()

    def _call(self, cmd: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            last: IpcError | None = None
            for _attempt in range(2):  # 古い接続が切れていたときのために、張り直して 1 回だけ再試行する
                fresh = self._sock is None
                try:
                    if self._sock is None:
                        self._sock = connect_seqpacket(self._path, self._timeout)
                    req_id = next(self._ids)
                    self._sock.send(proto.encode_request(req_id, cmd, args))
                    data = self._sock.recv(proto.MAX_MESSAGE_BYTES + 1)
                    if not data:
                        raise IpcError("responder が接続を閉じました")
                    resp = proto.decode_response(data)
                    if resp.id != req_id:
                        raise IpcError("responder の応答の id が要求と一致しません")
                except (OSError, IpcError) as exc:
                    self._drop()
                    last = exc if isinstance(exc, IpcError) else IpcError(f"responder と通信できません: {exc}")
                    if fresh:
                        break  # 張りたての接続で失敗したなら、再試行しても同じ
                    continue
                if not resp.ok:
                    raise ResponderError(resp.error_code or proto.ErrorCode.INTERNAL, resp.error_message or "")
                return resp.result or {}
            assert last is not None
            raise last

    def ping(self) -> None:
        self._call(proto.Cmd.PING)

    def status(self) -> dict[str, Any]:
        return self._call(proto.Cmd.STATUS)

    def block(self, direction: str, addr: str, ttl_s: int, reason: str = "", action_id: int = 0) -> dict[str, Any]:
        args: dict[str, Any] = {"dir": direction, "addr": addr, "ttl_s": ttl_s, "reason": reason[: proto.MAX_REASON]}
        if action_id:
            args["action_id"] = action_id
        return self._call(proto.Cmd.BLOCK, args)

    def unblock(self, direction: str, addr: str) -> bool:
        return bool(self._call(proto.Cmd.UNBLOCK, {"dir": direction, "addr": addr}).get("removed"))

    def entries(self) -> list[dict[str, Any]]:
        out = self._call(proto.Cmd.LIST).get("entries", [])
        if not isinstance(out, list):
            raise IpcError("responder の list の応答が不正です")
        return [e for e in out if isinstance(e, dict)]

    def flush(self) -> int:
        return int(self._call(proto.Cmd.FLUSH).get("removed", 0))

    def close(self) -> None:
        with self._lock:
            self._drop()
