"""テスト用の DNS メッセージビルダー。src の実装とは独立に、RFC 1035 から直接書く(実装を import しない)。"""

from __future__ import annotations

import struct


def name(text: str) -> bytes:
    """'www.example.com' → ワイヤ形式(圧縮なし)。'.' はルート。"""
    if text in ("", "."):
        return b"\x00"
    out = b""
    for label in text.rstrip(".").split("."):
        raw = label.encode("latin-1")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def raw_labels(*labels: bytes) -> bytes:
    """任意のバイト列のラベル(ドットや制御文字を含められる)からワイヤ形式の名前を作る。"""
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


def pointer(offset: int) -> bytes:
    return struct.pack("!H", 0xC000 | offset)


def header(ident: int = 0x1234, *, qr: int = 0, opcode: int = 0, aa: int = 0, tc: int = 0, rd: int = 1,
           ra: int = 0, ad: int = 0, cd: int = 0, rcode: int = 0,
           qd: int = 0, an: int = 0, ns: int = 0, ar: int = 0) -> bytes:
    flags = (qr << 15) | (opcode << 11) | (aa << 10) | (tc << 9) | (rd << 8) | (ra << 7) | (ad << 5) | (cd << 4) | rcode
    return struct.pack("!HHHHHH", ident, flags, qd, an, ns, ar)


def question(qname: bytes, qtype: int = 1, qclass: int = 1) -> bytes:
    return qname + struct.pack("!HH", qtype, qclass)


def record(rname: bytes, rtype: int, rdata: bytes, *, rclass: int = 1, ttl: int = 300) -> bytes:
    return rname + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def a_rdata(text: str) -> bytes:
    return bytes(int(x) for x in text.split("."))


def aaaa_rdata(groups: list[int]) -> bytes:
    return b"".join(struct.pack("!H", g) for g in groups)


def txt_rdata(*strings: bytes) -> bytes:
    return b"".join(bytes([len(s)]) + s for s in strings)


def opt_record(udp_size: int = 1232, ext_rcode: int = 0, version: int = 0, do: bool = False, rdata: bytes = b"") -> bytes:
    ttl = (ext_rcode << 24) | (version << 16) | (0x8000 if do else 0)
    return b"\x00" + struct.pack("!HHIH", 41, udp_size, ttl, len(rdata)) + rdata


def simple_query(qname: str = "www.example.com", qtype: int = 1, ident: int = 0xBEEF) -> bytes:
    return header(ident, qd=1) + question(name(qname), qtype)
