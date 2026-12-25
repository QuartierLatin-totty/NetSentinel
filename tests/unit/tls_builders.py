"""TLS の試験用の部品: 仕様(RFC 8446 / 5246)から ClientHello のバイト列を手で組む。解析側とは別の実装(struct だけ)で、期待値を独立に作る。"""

from __future__ import annotations

import struct

from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.loadtest.frames import ACK, PSH, ip4, tcp_frame

CLIENT = ip4(0x0A000005)
SERVER = ip4(0xC0A80001)
GREASE = 0x0A0A


def ext(etype: int, body: bytes) -> bytes:
    return struct.pack(">HH", etype, len(body)) + body


def sni_ext(name: str | bytes) -> bytes:
    raw = name.encode() if isinstance(name, str) else name
    entry = b"\x00" + struct.pack(">H", len(raw)) + raw
    return ext(0, struct.pack(">H", len(entry)) + entry)


def alpn_ext(*protos: str) -> bytes:
    lst = b"".join(bytes([len(p)]) + p.encode() for p in protos)
    return ext(16, struct.pack(">H", len(lst)) + lst)


def u16_list_ext(etype: int, values: list[int], *, one_byte_len: bool = False) -> bytes:
    body = b"".join(struct.pack(">H", v) for v in values)
    return ext(etype, (bytes([len(body)]) if one_byte_len else struct.pack(">H", len(body))) + body)


def versions_ext(*values: int) -> bytes:
    return u16_list_ext(43, list(values), one_byte_len=True)


def groups_ext(*values: int) -> bytes:
    return u16_list_ext(10, list(values))


def sigalgs_ext(*values: int) -> bytes:
    return u16_list_ext(13, list(values))


def hello_body(*, version: int = 0x0303, session_id: bytes = b"", ciphers: tuple[int, ...] = (0x1301, 0x1302, 0xC02F),
               compression: bytes = b"\x00", extensions: bytes | None = b"") -> bytes:
    cs = b"".join(struct.pack(">H", c) for c in ciphers)
    body = (struct.pack(">H", version) + bytes(range(32)) + bytes([len(session_id)]) + session_id
            + struct.pack(">H", len(cs)) + cs + bytes([len(compression)]) + compression)
    if extensions is not None:
        body += struct.pack(">H", len(extensions)) + extensions
    return body


def handshake(body: bytes, htype: int = 1) -> bytes:
    return bytes([htype]) + len(body).to_bytes(3, "big") + body


def record(payload: bytes, version: int = 0x0301, ctype: int = 0x16) -> bytes:
    return bytes([ctype]) + struct.pack(">HH", version, len(payload)) + payload


def client_hello(*, sni: str | None = "example.com", alpn: tuple[str, ...] = ("h2", "http/1.1"), versions: tuple[int, ...] = (0x0304, 0x0303),
                 groups: tuple[int, ...] = (0x001D, 0x0017), sigs: tuple[int, ...] = (0x0403, 0x0804), ech: bool = False,
                 ciphers: tuple[int, ...] = (0x1301, 0x1302, 0xC02F), padding: int = 0, extra: bytes = b"") -> bytes:
    """ふつうのブラウザに近い ClientHello(レコード込み)。"""
    parts = []
    if sni is not None:
        parts.append(sni_ext(sni))
    parts.append(groups_ext(*groups))
    parts.append(sigalgs_ext(*sigs))
    if alpn:
        parts.append(alpn_ext(*alpn))
    if versions:
        parts.append(versions_ext(*versions))
    if ech:
        parts.append(ext(0xFE0D, b"\x00" * 20))
    parts.append(extra)
    if padding:
        parts.append(ext(21, b"\x00" * padding))
    return record(handshake(hello_body(ciphers=ciphers, extensions=b"".join(parts))))


def frame(data: bytes, ts: int = 1_700_000_000_000_000_000, *, ifindex: int = 2, direction: Direction = Direction.OTHER) -> RawFrame:
    return RawFrame(ts_ns=ts, data=data, wire_len=len(data), cap_len=len(data), ifindex=ifindex, link_type=LinkType.ETHERNET, direction=direction, iface="eth0")


def tcp(payload: bytes, *, seq: int = 1000, sport: int = 40000, dport: int = 443, ts: int = 1_700_000_000_000_000_000, src: bytes = CLIENT,
        dst: bytes = SERVER, flags: int = PSH | ACK, snap: int | None = None, **kw) -> RawFrame:
    data = tcp_frame(src, dst, sport, dport, flags, payload, seq=seq)
    f = frame(data, ts, **kw)
    if snap is not None and len(data) > snap:
        f = RawFrame(ts_ns=ts, data=data[:snap], wire_len=len(data), cap_len=snap, ifindex=f.ifindex, link_type=f.link_type,
                     direction=f.direction, iface=f.iface)
    return f
