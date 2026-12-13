"""フローのテスト用: PacketSummary を直接組み立てる(パーサを通さない)。analysis とは独立。"""

from __future__ import annotations

import ipaddress

from netsentinel.core.models import Direction, PacketSummary

SYN, ACK, FIN, RST, PSH = 2, 16, 1, 4, 8
C, S = "10.0.0.1", "10.0.0.2"
NS = 1_000_000_000


def addr(text: str) -> bytes:
    return ipaddress.ip_address(text).packed


def pkt(t: float, src: str, sport: int, dst: str, dport: int, *, proto: int = 6, flags: int = 0, seq: int = 0, ack: int = 0,
        payload: int = 0, wire: int | None = None, vlan: int = -1, direction: Direction = Direction.OUT,
        ifindex: int = 1, pflags: int = 0, payload_off: int | None = None, ip_version: int | None = None,
        ts_ns: int | None = None) -> PacketSummary:
    """t: 秒(パケット時刻)。payload_off を省略すると、TCP なら 54、UDP なら 42(読めた)。0 を渡すと「読めない」。"""
    ipv = ip_version if ip_version is not None else (6 if ":" in src else 4)
    if payload_off is None:
        payload_off = 54 if proto == 6 else 42
    return PacketSummary(
        ts_ns if ts_ns is not None else round(t * NS), direction, ifindex, wire if wire is not None else 54 + payload,
        wire if wire is not None else 54 + payload, b"\x02" * 6, b"\x04" * 6, vlan, 0x0800 if ipv == 4 else 0x86DD, ipv,
        addr(src), addr(dst), proto, 64, sport, dport, flags if proto == 6 else 0, seq, ack, 1000, payload_off, payload,
        flags=pflags)


def c2s(t: float, flags: int = ACK, *, sport: int = 50000, dport: int = 443, src: str = C, dst: str = S, **kw) -> PacketSummary:
    return pkt(t, src, sport, dst, dport, flags=flags, **kw)


def s2c(t: float, flags: int = ACK, *, sport: int = 50000, dport: int = 443, src: str = C, dst: str = S, **kw) -> PacketSummary:
    return pkt(t, dst, dport, src, sport, flags=flags, **kw)


def handshake(t: float = 0.0, **kw) -> list[PacketSummary]:
    """SYN → SYN/ACK → ACK(client 50000 → server 443)。"""
    return [c2s(t, SYN, seq=1000, **kw), s2c(t + 0.001, SYN | ACK, seq=5000, ack=1001, **kw), c2s(t + 0.002, ACK, seq=1001, ack=5001, **kw)]


def teardown(t: float, **kw) -> list[PacketSummary]:
    return [c2s(t, FIN | ACK, **kw), s2c(t + 0.001, ACK, **kw), s2c(t + 0.002, FIN | ACK, **kw), c2s(t + 0.003, ACK, **kw)]
