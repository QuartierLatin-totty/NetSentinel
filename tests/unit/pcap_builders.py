"""テスト用に、pcap / pcapng のバイト列を「仕様書の表から手で」組み立てる。

本体(netsentinel.pcap)の reader / writer とは独立に書いてある(struct を使わず、int.to_bytes で
1フィールドずつ並べる)。本体と同じ勘違いをしていないことを確かめるための、第二の実装。
"""

from __future__ import annotations


def u(value: int, size: int, order: str) -> bytes:
    return value.to_bytes(size, order, signed=False)  # type: ignore[arg-type]


def pad4(raw: bytes) -> bytes:
    return raw + b"\0" * (-len(raw) % 4)


# ---------------- classic pcap ----------------


def classic_file(records: list[tuple[int, int, bytes, int]], *, order: str = "little", nanosecond: bool = False,
                 linktype: int = 1, snaplen: int = 65535, major: int = 2, minor: int = 4) -> bytes:
    """records: (ts_sec, ts_frac, データ, orig_len)。"""
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    out = u(magic, 4, order) + u(major, 2, order) + u(minor, 2, order)
    out += u(0, 4, order) + u(0, 4, order) + u(snaplen, 4, order) + u(linktype, 4, order)
    for sec, frac, data, orig in records:
        out += u(sec, 4, order) + u(frac, 4, order) + u(len(data), 4, order) + u(orig, 4, order) + data
    return out


# ---------------- pcapng ----------------


def option(code: int, value: bytes, order: str = "little") -> bytes:
    return u(code, 2, order) + u(len(value), 2, order) + pad4(value)


def end_option(order: str = "little") -> bytes:
    return u(0, 2, order) + u(0, 2, order)


def block(block_type: int, body: bytes, order: str = "little") -> bytes:
    assert len(body) % 4 == 0
    total = u(12 + len(body), 4, order)
    return u(block_type, 4, order) + total + body + total


def shb(order: str = "little", options: bytes = b"", major: int = 1) -> bytes:
    body = u(0x1A2B3C4D, 4, order) + u(major, 2, order) + u(0, 2, order) + b"\xff" * 8 + options
    return block(0x0A0D0D0A, body, order)


def idb(linktype: int = 1, options: bytes = b"", order: str = "little", snaplen: int = 0) -> bytes:
    return block(1, u(linktype, 2, order) + u(0, 2, order) + u(snaplen, 4, order) + options, order)


def epb(iface: int, ticks: int, data: bytes, orig: int | None = None, options: bytes = b"",
        order: str = "little") -> bytes:
    orig = len(data) if orig is None else orig
    body = u(iface, 4, order) + u(ticks >> 32, 4, order) + u(ticks & 0xFFFFFFFF, 4, order)
    body += u(len(data), 4, order) + u(orig, 4, order) + pad4(data) + options
    return block(6, body, order)


def spb(data: bytes, order: str = "little") -> bytes:
    return block(3, u(len(data), 4, order) + pad4(data), order)
