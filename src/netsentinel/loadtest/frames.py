"""負荷試験用の合成フレームの作り方(標準ライブラリのみ)。

チェックサムは計算しない(解析側は検証しない)。1 フレームを作るコストを小さく保つため、
固定部分は struct のフォーマットにまとめて一度に pack する。
"""

from __future__ import annotations

import struct

_ETH = struct.Struct("!6s6sH")
_IP4 = struct.Struct("!BBHHHBBH4s4s")
_TCP = struct.Struct("!HHIIBBHHH")
_UDP = struct.Struct("!HHHH")
_MAC_A = bytes.fromhex("02aabbccdd01")
_MAC_B = bytes.fromhex("02aabbccdd02")

SYN, ACK, FIN, RST, PSH = 0x02, 0x10, 0x01, 0x04, 0x08


def ip4(n: int) -> bytes:
    """整数 → IPv4 アドレス(4 バイト)。"""
    return (n & 0xFFFFFFFF).to_bytes(4, "big")


def tcp_frame(src: bytes, dst: bytes, sport: int, dport: int, flags: int, payload: bytes = b"", *, seq: int = 1, ack: int = 0) -> bytes:
    tcp = _TCP.pack(sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 8192, 0, 0) + payload
    return (_ETH.pack(_MAC_A, _MAC_B, 0x0800)
            + _IP4.pack(0x45, 0, 20 + len(tcp), 0x1234, 0, 64, 6, 0, src, dst) + tcp)


def udp_frame(src: bytes, dst: bytes, sport: int, dport: int, payload: bytes = b"") -> bytes:
    udp = _UDP.pack(sport, dport, 8 + len(payload), 0) + payload
    return (_ETH.pack(_MAC_A, _MAC_B, 0x0800)
            + _IP4.pack(0x45, 0, 20 + len(udp), 0x1234, 0, 64, 17, 0, src, dst) + udp)


def dns_query(ident: int, qname: str, qtype: int = 1) -> bytes:
    """DNS の問い合わせ(RD=1、質問 1 つ)。"""
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".") if p)
    return struct.pack("!HHHHHH", ident & 0xFFFF, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def tls_client_hello(sni: str, *, padding: int = 0) -> bytes:
    """TLS の ClientHello(レコード込み。SNI・ALPN・groups・署名方式・supported_versions つき)。padding: 末尾の padding 拡張のバイト数(大きくして分割させる用)。"""
    def ext(t: int, body: bytes) -> bytes:
        return struct.pack("!HH", t, len(body)) + body

    name = sni.encode("ascii")
    entry = b"\x00" + struct.pack("!H", len(name)) + name
    alpn = b"\x02h2\x08http/1.1"
    exts = (ext(0, struct.pack("!H", len(entry)) + entry) + ext(10, b"\x00\x06\x00\x1d\x00\x17\x00\x18")
            + ext(13, b"\x00\x04\x04\x03\x08\x04") + ext(16, struct.pack("!H", len(alpn)) + alpn) + ext(43, b"\x04\x03\x04\x03\x03"))
    if padding:
        exts += ext(21, b"\x00" * padding)
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00" + struct.pack("!H", 6) + b"\x13\x01\x13\x02\xc0\x2f" + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
