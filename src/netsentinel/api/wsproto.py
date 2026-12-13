"""WebSocket(RFC 6455)のフレームの読み書き。ソケットに触らない純粋な部分(そのままファジングできる)。

相手(ブラウザなど)は信頼できない入力の送り手なので、**厳格**に読む:
  * クライアント → サーバのフレームは必ずマスクつき / 予約ビット・未知の opcode・最短でない長さの表現は、プロトコル違反(1002)
  * 長さは、ヘッダが読めた時点で上限を検査する(巨大なフレームをためこまない)(1009)
  * 制御フレーム(close / ping / pong)は 125 バイト以下・断片化しない
  * テキストは厳密な UTF-8(1007)。断片化したメッセージは、合計の大きさに上限をかける
  * binary は受け付けない(1003)
サーバ → クライアントのフレームはマスクなしで作る。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_CONT, OP_TEXT, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA
_KNOWN_OPS = {OP_CONT, OP_TEXT, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG}

CLOSE_NORMAL, CLOSE_GOING_AWAY, CLOSE_PROTOCOL, CLOSE_UNSUPPORTED = 1000, 1001, 1002, 1003
CLOSE_BAD_DATA, CLOSE_POLICY, CLOSE_TOO_BIG, CLOSE_INTERNAL = 1007, 1008, 1009, 1011
CLOSE_UNAUTHORIZED = 4401  # アプリ固有(4000〜4999): 認証できなかった


class WsProtocolError(Exception):
    """相手のプロトコル違反。code は close フレームに入れる番号。"""

    def __init__(self, code: int, reason: str) -> None:
        super().__init__(reason)
        self.code, self.reason = code, reason


@dataclass(frozen=True, slots=True)
class WsEvent:
    kind: str  # "text" | "ping" | "pong" | "close"
    text: str = ""  # text のとき
    payload: bytes = b""  # ping / pong のとき
    code: int = CLOSE_NORMAL  # close のとき(番号が無ければ 1005 相当として 1000 を入れる)
    reason: str = ""


def accept_key(client_key: str) -> str:
    """Sec-WebSocket-Accept の値(RFC 6455 §4.2.2)。"""
    return base64.b64encode(hashlib.sha1((client_key + GUID).encode("ascii")).digest()).decode("ascii")


def valid_client_key(key: str | None) -> bool:
    """Sec-WebSocket-Key は、16 バイトの base64(24 文字)。"""
    if key is None or len(key) != 24:
        return False
    try:
        return len(base64.b64decode(key, validate=True)) == 16
    except (binascii.Error, ValueError):
        return False


def encode_frame(opcode: int, payload: bytes = b"") -> bytes:
    """サーバ → クライアントのフレーム(FIN あり・マスクなし)。"""
    n = len(payload)
    if opcode >= 0x8 and n > 125:
        raise ValueError("制御フレームは 125 バイトまで")
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + n.to_bytes(2, "big")
    else:
        head += bytes([127]) + n.to_bytes(8, "big")
    return head + payload


def encode_close(code: int, reason: str = "") -> bytes:
    return encode_frame(OP_CLOSE, code.to_bytes(2, "big") + reason.encode("utf-8")[:123])


def _unmask(mask: bytes, data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b""
    key = (mask * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(key, "big")).to_bytes(n, "big")


def _valid_close_code(code: int) -> bool:
    return code in (1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014) or 3000 <= code <= 4999


class FrameReader:
    """受信したバイト列を足していくと、完成したイベントが取り出せる。"""

    def __init__(self, max_message: int = 4096) -> None:
        self.max_message = max_message
        self._buf = bytearray()
        self._frag_op: int | None = None  # 断片化したメッセージの種類(None = 途中ではない)
        self._frag = bytearray()

    def buffered(self) -> int:
        return len(self._buf)

    def feed(self, data: bytes) -> list[WsEvent]:
        self._buf += data
        events: list[WsEvent] = []
        while True:
            parsed = self._parse_one()
            if parsed is None:
                return events
            fin, opcode, payload = parsed
            event = self._assemble(fin, opcode, payload)
            if event is not None:
                events.append(event)
                if event.kind == "close":
                    self._buf.clear()
                    return events

    # ---- フレーム 1 つ
    def _parse_one(self) -> tuple[bool, int, bytes] | None:
        buf = self._buf
        if len(buf) < 2:
            return None
        b0, b1 = buf[0], buf[1]
        if b0 & 0x70:
            raise WsProtocolError(CLOSE_PROTOCOL, "予約ビットは使えません")
        opcode = b0 & 0x0F
        if opcode not in _KNOWN_OPS:
            raise WsProtocolError(CLOSE_PROTOCOL, "未知の opcode")
        if not b1 & 0x80:
            raise WsProtocolError(CLOSE_PROTOCOL, "クライアントのフレームはマスクが必要です")
        fin = bool(b0 & 0x80)
        n = b1 & 0x7F
        pos = 2
        if n == 126:
            if len(buf) < 4:
                return None
            n, pos = int.from_bytes(buf[2:4], "big"), 4
            if n < 126:
                raise WsProtocolError(CLOSE_PROTOCOL, "長さの表現が最短ではありません")
        elif n == 127:
            if len(buf) < 10:
                return None
            n, pos = int.from_bytes(buf[2:10], "big"), 10
            if n < 65536 or n >> 63:
                raise WsProtocolError(CLOSE_PROTOCOL, "長さの表現が不正です")
        if opcode >= 0x8 and (not fin or n > 125):
            raise WsProtocolError(CLOSE_PROTOCOL, "制御フレームは断片化・126 バイト以上にできません")
        if n > self.max_message:  # 中身が届くのを待たずに拒否(ためこまない)
            raise WsProtocolError(CLOSE_TOO_BIG, "メッセージが大きすぎます")
        if len(buf) < pos + 4 + n:
            return None
        mask = bytes(buf[pos:pos + 4])
        payload = _unmask(mask, bytes(buf[pos + 4:pos + 4 + n]))
        del buf[:pos + 4 + n]
        return fin, opcode, payload

    # ---- メッセージの組み立て
    def _assemble(self, fin: bool, opcode: int, payload: bytes) -> WsEvent | None:
        if opcode == OP_PING:
            return WsEvent("ping", payload=payload)
        if opcode == OP_PONG:
            return WsEvent("pong", payload=payload)
        if opcode == OP_CLOSE:
            return self._close_event(payload)
        if opcode == OP_BINARY:
            raise WsProtocolError(CLOSE_UNSUPPORTED, "binary は受け付けません")
        if opcode == OP_TEXT:
            if self._frag_op is not None:
                raise WsProtocolError(CLOSE_PROTOCOL, "断片化したメッセージの途中に新しいメッセージが来ました")
            if fin:
                return WsEvent("text", text=self._decode(payload))
            self._frag_op, self._frag = OP_TEXT, bytearray(payload)
            return None
        # OP_CONT
        if self._frag_op is None:
            raise WsProtocolError(CLOSE_PROTOCOL, "続きのフレームが、始まりなしに来ました")
        if len(self._frag) + len(payload) > self.max_message:
            raise WsProtocolError(CLOSE_TOO_BIG, "メッセージが大きすぎます")
        self._frag += payload
        if not fin:
            return None
        data, self._frag, self._frag_op = bytes(self._frag), bytearray(), None
        return WsEvent("text", text=self._decode(data))

    @staticmethod
    def _decode(data: bytes) -> str:
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise WsProtocolError(CLOSE_BAD_DATA, "UTF-8 ではありません") from None

    def _close_event(self, payload: bytes) -> WsEvent:
        if not payload:
            return WsEvent("close")
        if len(payload) == 1:
            raise WsProtocolError(CLOSE_PROTOCOL, "close の中身が不正です")
        code = int.from_bytes(payload[:2], "big")
        if not _valid_close_code(code):
            raise WsProtocolError(CLOSE_PROTOCOL, "close の番号が不正です")
        return WsEvent("close", code=code, reason=self._decode(payload[2:]))
