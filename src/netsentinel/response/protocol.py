"""core ⇄ responder の通信規約(JSON、1 メッセージ = 1 通、AF_UNIX + SOCK_SEQPACKET)。形は agent の control と同じ。

要求  {"v": 1, "id": <整数>, "cmd": "<コマンド>", "args": {…}}
応答  {"v": 1, "id": <同じ>, "ok": true, "result": {…}} / {"v": 1, "id": <同じ>, "ok": false, "error": {"code": "…", "message": "…"}}

コマンド
  ping     {}                                                       → {}
  status   {}                                                       → {"backend", "ready", "entries", "max_entries", "max_ttl_s", "protected_count", "started_ns"}
  block    {"dir": "in"|"out", "addr": str, "ttl_s": int,           → {"dir", "addr", "ttl_s", "expires_in_s", "replaced": bool}
            "reason": str, "action_id"?: int}
  unblock  {"dir": "in"|"out", "addr": str}                          → {"removed": bool}
  list     {}                                                       → {"entries": [{"dir", "addr", "expires_in_s"}]}
  flush    {}                                                       → {"removed": int}

responder は core を信用しない(core が乗っ取られても、安全装置を超えられない)。引数はすべて型・範囲・許可で検査し、
未知のキーは拒否する。安全判定(保護アドレス・上限・TTL の最大)は responder 自身の起動引数で決まり、要求では変えられない。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from netsentinel.core.errors import IpcError
from netsentinel.core.models.response import DIRECTIONS, MAX_TEXT

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 64 * 1024
MAX_REASON = 200
MAX_TTL_S = 7 * 86400


class Cmd:
    PING = "ping"
    STATUS = "status"
    BLOCK = "block"
    UNBLOCK = "unblock"
    LIST = "list"
    FLUSH = "flush"
    ALL = frozenset({PING, STATUS, BLOCK, UNBLOCK, LIST, FLUSH})


class ErrorCode:
    BAD_REQUEST = "bad_request"  # JSON や引数の型・範囲が不正
    UNKNOWN_COMMAND = "unknown_command"
    REFUSED = "refused"  # 安全装置が止めた(保護アドレス・特殊アドレス・TTL が上限超え)
    LIMIT = "limit"  # 上限(同時の件数・1 分あたりの新規)
    BACKEND = "backend"  # nftables の操作が失敗した
    INTERNAL = "internal"


class RequestError(Exception):
    """要求の検証エラー(応答に、同じ id と code を載せる)。"""

    def __init__(self, code: str, message: str, request_id: int = 0) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.request_id = request_id


@dataclass(frozen=True, slots=True)
class Request:
    id: int
    cmd: str
    args: dict[str, Any]


@dataclass(frozen=True, slots=True)
class Response:
    id: int
    ok: bool
    result: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _dumps(obj: dict[str, Any]) -> bytes:
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_MESSAGE_BYTES:
        raise IpcError(f"メッセージが大きすぎます: {len(data)} > {MAX_MESSAGE_BYTES}")
    return data


def encode_request(req_id: int, cmd: str, args: dict[str, Any] | None = None) -> bytes:
    return _dumps({"v": PROTOCOL_VERSION, "id": req_id, "cmd": cmd, "args": args or {}})


def encode_ok(req_id: int, result: dict[str, Any] | None = None) -> bytes:
    return _dumps({"v": PROTOCOL_VERSION, "id": req_id, "ok": True, "result": result or {}})


def encode_error(req_id: int, code: str, message: str) -> bytes:
    return _dumps({"v": PROTOCOL_VERSION, "id": req_id, "ok": False, "error": {"code": code, "message": message[:MAX_TEXT]}})


def _parse(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_MESSAGE_BYTES:
        raise ValueError(f"メッセージが大きすぎます({len(data)} バイト)")
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"JSON として解釈できません: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("トップレベルは JSON オブジェクトでなければなりません")
    if obj.get("v") != PROTOCOL_VERSION:
        raise ValueError(f"未対応のプロトコルバージョンです: {obj.get('v')!r}")
    return obj


def decode_request(data: bytes) -> Request:
    req_id = 0
    try:
        obj = _parse(data)
        raw_id = obj.get("id")
        if not _is_int(raw_id) or raw_id < 0:
            raise ValueError("id は 0 以上の整数でなければなりません")
        req_id = raw_id
        extra = sorted(set(obj) - {"v", "id", "cmd", "args"})
        if extra:
            raise ValueError(f"未知のキーです: {', '.join(map(str, extra))}")
        cmd = obj.get("cmd")
        if not isinstance(cmd, str):
            raise ValueError("cmd は文字列でなければなりません")
        args = obj.get("args", {})
        if not isinstance(args, dict):
            raise ValueError("args はオブジェクトでなければなりません")
    except ValueError as exc:
        raise RequestError(ErrorCode.BAD_REQUEST, str(exc), req_id) from None
    if cmd not in Cmd.ALL:
        raise RequestError(ErrorCode.UNKNOWN_COMMAND, f"未知のコマンドです: {cmd[:40]!r}", req_id)
    return Request(req_id, cmd, args)


def decode_response(data: bytes) -> Response:
    """responder からの応答。不正な応答は IpcError(プロトコル違反)。"""
    try:
        obj = _parse(data)
        req_id = obj.get("id")
        if not _is_int(req_id):
            raise ValueError("id が整数ではありません")
        ok = obj.get("ok")
        if not isinstance(ok, bool):
            raise ValueError("ok が真偽値ではありません")
        if ok:
            result = obj.get("result", {})
            if not isinstance(result, dict):
                raise ValueError("result がオブジェクトではありません")
            return Response(req_id, True, result=result)
        error = obj.get("error")
        if not isinstance(error, dict) or not isinstance(error.get("code"), str):
            raise ValueError("error の形式が不正です")
        return Response(req_id, False, error_code=error["code"], error_message=str(error.get("message", "")))
    except ValueError as exc:
        raise IpcError(f"responder の応答が不正です: {exc}") from None


# ---------------------------------------------------------------- 引数の検証(responder 側)


def _no_unknown(args: dict[str, Any], allowed: set[str]) -> None:
    extra = sorted(set(args) - allowed)
    if extra:
        raise RequestError(ErrorCode.BAD_REQUEST, f"未知の引数です: {', '.join(map(str, extra))}")


def _direction(args: dict[str, Any]) -> str:
    d = args.get("dir")
    if d not in DIRECTIONS:
        raise RequestError(ErrorCode.BAD_REQUEST, f"dir は {list(DIRECTIONS)} のいずれか")
    return str(d)


def _addr(args: dict[str, Any]) -> str:
    a = args.get("addr")
    if not isinstance(a, str) or not a or len(a) > 64:
        raise RequestError(ErrorCode.BAD_REQUEST, "addr は空でない文字列(IP アドレス)でなければなりません")
    return a  # 中身(正規化・安全判定)は responder が、safety で検査する


@dataclass(frozen=True, slots=True)
class BlockArgs:
    direction: str
    addr: str
    ttl_s: int
    reason: str
    action_id: int


def parse_block_args(args: dict[str, Any]) -> BlockArgs:
    _no_unknown(args, {"dir", "addr", "ttl_s", "reason", "action_id"})
    ttl = args.get("ttl_s")
    if not _is_int(ttl) or not 1 <= ttl <= MAX_TTL_S:
        raise RequestError(ErrorCode.BAD_REQUEST, "ttl_s は 1 秒〜7 日の整数でなければなりません")
    reason = args.get("reason", "")
    if not isinstance(reason, str) or len(reason) > MAX_REASON:
        raise RequestError(ErrorCode.BAD_REQUEST, f"reason は {MAX_REASON} 文字以内の文字列でなければなりません")
    aid = args.get("action_id", 0)
    if not _is_int(aid) or aid < 0:
        raise RequestError(ErrorCode.BAD_REQUEST, "action_id は 0 以上の整数でなければなりません")
    return BlockArgs(_direction(args), _addr(args), ttl, reason, aid)


def parse_unblock_args(args: dict[str, Any]) -> tuple[str, str]:
    _no_unknown(args, {"dir", "addr"})
    return _direction(args), _addr(args)


def require_no_args(args: dict[str, Any]) -> None:
    _no_unknown(args, set())
