"""API テストの共通部品。WebSocket のクライアントは、サーバ側の wsproto を使わずに**独立して**書いてある(互いの検算になる)。"""

from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import struct
import time
from dataclasses import dataclass
from typing import Any

from netsentinel.api import ApiContext, ApiServer, SnapshotHub
from netsentinel.config import ApiSection

TOKEN = "T0kenForTests_abcdefghijklmnopqrstuvwxyz-0123456789"  # 32 文字以上


@dataclass
class Resp:
    status: int
    body: bytes
    headers: dict[str, str]

    def json(self) -> Any:
        return json.loads(self.body)


class Api:
    """ApiServer を port=0 で起動する(`with Api() as api:`)。"""

    def __init__(self, ctx: ApiContext | None = None, *, token: str = TOKEN, **cfg: Any) -> None:
        self.hub = ctx.hub if ctx is not None else SnapshotHub()
        self.ctx = ctx or ApiContext(hub=self.hub, status=lambda: {"version": "test"})
        self.token = token
        self.cfg = ApiSection(**{"enabled": True, "port": 0, **cfg})
        self.server = ApiServer(self.cfg, self.ctx, token)
        self.host = self.port = None  # type: ignore[assignment]

    def __enter__(self) -> Api:
        self.host, self.port = self.server.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.close(timeout=5)

    @property
    def origin(self) -> str:
        return f"http://{self.host}:{self.port}"

    def get(self, path: str, headers: dict[str, str] | None = None, *, auth: bool = True, method: str = "GET", body: bytes | None = None) -> Resp:
        h = dict(headers or {})
        if auth and "Authorization" not in h:
            h["Authorization"] = f"Bearer {self.token}"
        c = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            c.request(method, path, body=body, headers=h)
            r = c.getresponse()
            return Resp(r.status, r.read(), {k.lower(): v for k, v in r.getheaders()})
        finally:
            c.close()

    def raw(self, data: bytes, *, timeout: float = 5.0, read: bool = True) -> bytes:
        """生のバイト列を送って、閉じられるまで(または timeout まで)の応答を返す。"""
        s = socket.create_connection((self.host, self.port), timeout=timeout)
        try:
            s.sendall(data)
            if not read:
                return b""
            out = b""
            try:
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    out += chunk
            except (TimeoutError, ConnectionResetError):
                pass
            return out
        finally:
            s.close()

    def ws(self, **kw: Any) -> WsClient:
        return WsClient(self.host, self.port, **kw)


def status_of(raw_response: bytes) -> int:
    return int(raw_response.split(b" ", 2)[1]) if raw_response.startswith(b"HTTP/") else 0


def mask_payload(mask: bytes, payload: bytes) -> bytes:
    return bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def client_frame(opcode: int, payload: bytes = b"", *, fin: bool = True, mask: bool = True, rsv: int = 0, force_len: str | None = None) -> bytes:
    """クライアント → サーバのフレーム。force_len="16" / "64" で、最短でない長さの表現を作れる。"""
    b0 = (0x80 if fin else 0) | (rsv << 4) | opcode
    n = len(payload)
    mbit = 0x80 if mask else 0
    if force_len == "16" or (force_len is None and 126 <= n < 65536):
        head = bytes([b0, mbit | 126]) + struct.pack(">H", n)
    elif force_len == "64" or (force_len is None and n >= 65536):
        head = bytes([b0, mbit | 127]) + struct.pack(">Q", n)
    else:
        head = bytes([b0, mbit | n])
    if not mask:
        return head + payload
    m = os.urandom(4)
    return head + m + mask_payload(m, payload)


class WsClient:
    def __init__(self, host: str, port: int, *, token_header: str | None = None, origin: str | None = "auto", host_header: str | None = None,
                 extra: dict[str, str] | None = None, key: str | None = None, path: str = "/api/v1/ws", version: str | None = "13",
                 upgrade: bool = True, timeout: float = 5.0, handshake: bool = True) -> None:
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""
        self.status = 0
        self.headers: dict[str, str] = {}
        self.key = key or base64.b64encode(os.urandom(16)).decode()
        lines = [f"GET {path} HTTP/1.1", f"Host: {host_header or f'{host}:{port}'}"]
        if upgrade:
            lines += ["Upgrade: websocket", "Connection: Upgrade"]
        lines.append(f"Sec-WebSocket-Key: {self.key}")
        if version is not None:
            lines.append(f"Sec-WebSocket-Version: {version}")
        if origin == "auto":
            origin = f"http://{host}:{port}"
        if origin is not None:
            lines.append(f"Origin: {origin}")
        if token_header is not None:
            lines.append(f"Authorization: Bearer {token_header}")
        for k, v in (extra or {}).items():
            lines.append(f"{k}: {v}")
        self.request = ("\r\n".join(lines) + "\r\n\r\n").encode()
        if handshake:
            self.handshake()

    def handshake(self, send: bool = True) -> None:
        if send:
            self.sock.sendall(self.request)
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        self.status = int(lines[0].split(" ")[1]) if lines and lines[0].startswith("HTTP/") else 0
        self.headers = {k.lower(): v for k, _, v in (ln.partition(": ") for ln in lines[1:])}
        if self.status != 101:  # 本文(JSON)も読む
            n = int(self.headers.get("content-length", "0"))
            while len(self.buf) < n:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                self.buf += chunk

    @property
    def accept_ok(self) -> bool:
        import hashlib
        expected = base64.b64encode(hashlib.sha1((self.key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        return self.headers.get("sec-websocket-accept") == expected

    # ---- 送る
    def send_raw(self, data: bytes) -> None:
        self.sock.sendall(data)

    def send_frame(self, opcode: int, payload: bytes = b"", **kw: Any) -> None:
        self.sock.sendall(client_frame(opcode, payload, **kw))

    def send_text(self, text: str) -> None:
        self.send_frame(0x1, text.encode())

    def send_json(self, obj: Any) -> None:
        self.send_text(json.dumps(obj))

    def auth(self, token: str = TOKEN) -> None:
        self.send_json({"type": "auth", "token": token})

    # ---- 受ける(サーバ → クライアントは、マスクなし)
    def recv_frame(self, timeout: float | None = None) -> tuple[int, bytes] | None:
        """1 フレーム。時間切れなら None。接続が閉じられていれば EOFError。"""
        old = self.sock.gettimeout()
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            while True:
                parsed = self._parse()
                if parsed is not None:
                    return parsed
                try:
                    chunk = self.sock.recv(65536)
                except TimeoutError:
                    return None
                except ConnectionResetError:
                    raise EOFError from None
                if not chunk:
                    raise EOFError
                self.buf += chunk
        finally:
            self.sock.settimeout(old)

    def _parse(self) -> tuple[int, bytes] | None:
        b = self.buf
        if len(b) < 2:
            return None
        assert not b[1] & 0x80, "サーバのフレームにマスクがある"
        assert b[0] & 0x80, "サーバが断片化した"
        n, pos = b[1] & 0x7F, 2
        if n == 126:
            if len(b) < 4:
                return None
            n, pos = struct.unpack(">H", b[2:4])[0], 4
        elif n == 127:
            if len(b) < 10:
                return None
            n, pos = struct.unpack(">Q", b[2:10])[0], 10
        if len(b) < pos + n:
            return None
        op, payload = b[0] & 0x0F, bytes(b[pos:pos + n])
        self.buf = b[pos + n:]
        return op, payload

    def recv_json(self, timeout: float = 5.0, *, kinds: tuple[str, ...] | None = None) -> dict[str, Any]:
        """次の JSON テキスト(ping は読み飛ばす)。kinds を渡すと、その type が来るまで読み飛ばす。"""
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("JSON が来ません")
            f = self.recv_frame(remaining)
            if f is None:
                raise TimeoutError("JSON が来ません")
            op, payload = f
            if op == 0x9:
                self.send_frame(0xA, payload)
                continue
            if op == 0x8:
                raise EOFError(f"close {payload[:2].hex()}")
            if op == 0x1:
                msg = json.loads(payload)
                if kinds is None or msg.get("type") in kinds:
                    return msg

    def wait_close(self, timeout: float = 5.0, *, answer_pings: bool = True) -> int | None:
        """close フレームが来るまで読む。その番号(中身が無ければ 1005)。close の前に切られたら -1、時間切れは None。"""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                f = self.recv_frame(max(0.05, deadline - time.monotonic()))
            except EOFError:
                return -1
            if f is None:
                continue
            op, payload = f
            if op == 0x9 and answer_pings:
                try:
                    self.send_frame(0xA, payload)
                except OSError:
                    pass
            if op == 0x8:
                return struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else 1005
        return None

    def closed_by_server(self, timeout: float = 5.0) -> bool:
        """サーバが接続を閉じた(EOF)か。それまでのフレームは読み捨てる。"""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self.recv_frame(0.1)
            except EOFError:
                return True
        return False

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> WsClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
