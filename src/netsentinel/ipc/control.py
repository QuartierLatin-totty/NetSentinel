"""control チャネルのプロトコル: core ⇄ agent の要求/応答(JSON、1メッセージ = 1通)。

トランスポートは AF_UNIX + SOCK_SEQPACKET なので、メッセージの境界はソケットが保つ
(TCP のような「長さを先頭に付けて読む」処理は要らない)。

要求  {"v": 1, "id": <整数>, "cmd": "<コマンド>", "args": {…}}
応答  {"v": 1, "id": <要求と同じ>, "ok": true,  "result": {…}}
      {"v": 1, "id": <要求と同じ>, "ok": false, "error": {"code": "<ErrorCode>", "message": "…"}}

コマンド
  ping             {}                                         → {}
  list_interfaces  {}                                         → {"interfaces": [{…, "allowed": bool}]}
  start            {"iface": str, "snaplen"?: int,            → {"iface", "snaplen", "bpf_filter"}
                    "bpf_filter"?: str|null}
  stop             {}                                         → status(冪等: 動いていなくても成功)
  status           {}                                         → status

control の入力は「信頼しない」。agent は、core が乗っ取られても許可範囲を超えられないよう、
すべての引数を型・範囲・許可リストで検査する(未知のキーも拒否する)。
フィルタ式は文字列のまま渡し、BPF へのコンパイルは agent 自身が行う(生の BPF は受け付けない)。
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any

from netsentinel.core.errors import AgentError, IpcError
from netsentinel.core.models import InterfaceInfo, LinkType, OperState

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 64 * 1024

CONTROL_SOCKET = "control.sock"
DATA_SOCKET = "data.sock"


class Command:
    PING = "ping"
    LIST_INTERFACES = "list_interfaces"
    START = "start"
    STOP = "stop"
    STATUS = "status"

    ALL = frozenset({PING, LIST_INTERFACES, START, STOP, STATUS})


class ErrorCode:
    BAD_REQUEST = "bad_request"  # JSON や引数の型・範囲が不正
    UNKNOWN_COMMAND = "unknown_command"
    NOT_ALLOWED = "not_allowed"  # agent の許可範囲外(許可リストにない IF、snaplen 超過)
    INVALID_FILTER = "invalid_filter"  # フィルタ式の誤り
    PERMISSION_DENIED = "permission_denied"  # agent にキャプチャ権限がない
    CAPTURE_ERROR = "capture_error"  # IF が見つからない/DOWN など
    ALREADY_RUNNING = "already_running"
    NO_DATA_CLIENT = "no_data_client"  # data チャネルが未接続(先に data へ接続してから start)
    INTERNAL = "internal"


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


# ============================ エンコード / デコード ============================


def _dumps(obj: dict[str, Any]) -> bytes:
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_MESSAGE_BYTES:
        raise IpcError(f"control メッセージが大きすぎます: {len(data)} > {MAX_MESSAGE_BYTES}")
    return data


def encode_request(req_id: int, cmd: str, args: dict[str, Any] | None = None) -> bytes:
    return _dumps({"v": PROTOCOL_VERSION, "id": req_id, "cmd": cmd, "args": args or {}})


def encode_ok(req_id: int, result: dict[str, Any] | None = None) -> bytes:
    return _dumps({"v": PROTOCOL_VERSION, "id": req_id, "ok": True, "result": result or {}})


def encode_error(req_id: int, code: str, message: str) -> bytes:
    return _dumps({"v": PROTOCOL_VERSION, "id": req_id, "ok": False,
                   "error": {"code": code, "message": message}})


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)  # bool は int のサブクラスなので除く


def _parse_json_object(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_MESSAGE_BYTES:
        raise ValueError(f"メッセージが大きすぎます({len(data)} バイト)")
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"JSON として解釈できません: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("トップレベルは JSON オブジェクトでなければなりません")
    if obj.get("v") != PROTOCOL_VERSION:
        raise ValueError(f"未対応のプロトコルバージョンです: {obj.get('v')!r}(対応: {PROTOCOL_VERSION})")
    return obj


class RequestError(AgentError):
    """要求の検証エラー。id が読み取れていれば request_id に持つ(応答に同じ id を載せるため)。"""

    def __init__(self, code: str, message: str, request_id: int = 0) -> None:
        super().__init__(code, message)
        self.request_id = request_id


def decode_request(data: bytes) -> Request:
    """要求を検証して Request にする。不正なら RequestError(bad_request / unknown_command)。

    id が有効に読み取れた要求のエラーには、その id を載せる(クライアントが応答を要求に対応づけられる)。
    id すら読み取れないときだけ 0。
    """
    req_id = 0
    try:
        obj = _parse_json_object(data)
        raw_id = obj.get("id")
        if not _is_int(raw_id) or raw_id < 0:
            raise ValueError("id は 0 以上の整数でなければなりません")
        req_id = raw_id
        cmd = obj.get("cmd")
        if not isinstance(cmd, str):
            raise ValueError("cmd は文字列でなければなりません")
        args = obj.get("args", {})
        if not isinstance(args, dict):
            raise ValueError("args はオブジェクトでなければなりません")
    except ValueError as exc:
        raise RequestError(ErrorCode.BAD_REQUEST, str(exc), req_id) from None
    if cmd not in Command.ALL:
        raise RequestError(ErrorCode.UNKNOWN_COMMAND, f"未知のコマンドです: {cmd!r}", req_id)
    return Request(req_id, cmd, args)


def decode_response(data: bytes) -> Response:
    """応答を Response にする。agent からの不正な応答は IpcError(プロトコル違反)。"""
    try:
        obj = _parse_json_object(data)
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
        raise IpcError(f"agent の応答が不正です: {exc}") from None


# ============================ 引数の検証(サーバ側) ============================


def reject_unknown_args(args: dict[str, Any], allowed: set[str]) -> None:
    extra = sorted(set(args) - allowed)
    if extra:
        raise AgentError(ErrorCode.BAD_REQUEST, f"未知の引数です: {', '.join(extra)}")


def require_str(args: dict[str, Any], name: str) -> str:
    value = args.get(name)
    if not isinstance(value, str) or not value:
        raise AgentError(ErrorCode.BAD_REQUEST, f"{name} は空でない文字列でなければなりません")
    return value


def optional_str(args: dict[str, Any], name: str) -> str | None:
    value = args.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise AgentError(ErrorCode.BAD_REQUEST, f"{name} は文字列か null でなければなりません")
    return value


def optional_int(args: dict[str, Any], name: str) -> int | None:
    value = args.get(name)
    if value is None:
        return None
    if not _is_int(value):
        raise AgentError(ErrorCode.BAD_REQUEST, f"{name} は整数でなければなりません")
    return value


# ============================ 状態・インターフェース情報 ============================


@dataclass(frozen=True, slots=True)
class AgentStatus:
    """agent の現在の状態と、取りこぼしの会計。

    frames_captured = frames_sent + agent_drops(+ キューに残っている分)が成り立つ。
    kernel_drops はカーネルが捨てた分で、frames_captured には含まれない(agent は見ていない)。
    """

    state: str = "idle"  # "idle" | "capturing"
    iface: str | None = None
    snaplen: int | None = None
    bpf_filter: str | None = None
    frames_captured: int = 0
    frames_sent: int = 0
    batches_sent: int = 0
    batches_dropped: int = 0
    kernel_drops: int = 0
    agent_drops: int = 0
    queue_depth: int = 0
    data_connected: bool = False
    stop_reason: str | None = None  # 直近の停止理由("requested" "control_disconnected" "data_peer_closed" …)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentStatus:
        try:
            return cls(**data)
        except TypeError as exc:
            raise IpcError(f"status の形式が不正です: {exc}") from None


@dataclass(frozen=True, slots=True)
class AgentInterface:
    """agent が報告するインターフェース情報。allowed=False のものは start できない。"""

    info: InterfaceInfo
    allowed: bool


def interface_to_dict(info: InterfaceInfo, *, allowed: bool) -> dict[str, Any]:
    return {
        "name": info.name, "index": info.index, "admin_up": info.admin_up,
        "operstate": info.operstate.value, "mtu": info.mtu, "mac": info.mac,
        "is_loopback": info.is_loopback, "is_virtual": info.is_virtual,
        "link_type": int(info.link_type) if info.link_type is not None else None,
        "capturable": info.capturable, "allowed": allowed,
    }


def interface_from_dict(data: dict[str, Any]) -> AgentInterface:
    try:
        link_type = LinkType(data["link_type"]) if data["link_type"] is not None else None
        info = InterfaceInfo(
            name=data["name"], index=data["index"], admin_up=data["admin_up"],
            operstate=OperState.parse(data["operstate"]), mtu=data["mtu"], mac=data["mac"],
            is_loopback=data["is_loopback"], is_virtual=data["is_virtual"], link_type=link_type,
        )
        return AgentInterface(info, bool(data["allowed"]))
    except (KeyError, ValueError, TypeError) as exc:
        raise IpcError(f"interface の形式が不正です: {exc!r}") from None
