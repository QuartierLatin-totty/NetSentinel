"""テスト用のパケット生成ヘルパーと、フィルタ検証用の「パケット集(コーパス)」。

チェックサムは計算しない(BPF は見ない)。各パケットには、フィルタ言語が約束する意味を
人間が書き下した属性(family, l4, ポート, アドレス…)を付けておく。これがテストの「正解」の
情報源で、コンパイラの実装とは独立している。
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

ETH_P_IP, ETH_P_IPV6, ETH_P_ARP = 0x0800, 0x86DD, 0x0806
TCP, UDP, ICMP, ICMPV6, HOPOPTS = 6, 17, 1, 58, 0

MAC_DST = bytes.fromhex("02aabbccdd01")
MAC_SRC = bytes.fromhex("02aabbccdd02")


def eth(payload: bytes, ethertype: int) -> bytes:
    return MAC_DST + MAC_SRC + struct.pack("!H", ethertype) + payload


def ipv4(
    payload: bytes, proto: int, src: str, dst: str, *,
    options: bytes = b"", frag_offset: int = 0, more_fragments: bool = False,
) -> bytes:
    assert len(options) % 4 == 0
    ihl = 5 + len(options) // 4
    flags_frag = (0x2000 if more_fragments else 0) | frag_offset
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + len(payload), 0x1234, flags_frag,
        64, proto, 0, ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed,
    )
    return header + options + payload


def ipv6(payload: bytes, next_header: int, src: str, dst: str) -> bytes:
    header = struct.pack(
        "!IHBB16s16s", 0x60000000, len(payload), next_header, 64,
        ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed,
    )
    return header + payload


def tcp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIHHHH", sport, dport, 1, 0, (5 << 12) | 0x02, 8192, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp_echo() -> bytes:
    return struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"ping"


def icmp6_echo() -> bytes:
    return struct.pack("!BBHHH", 128, 0, 0, 1, 1) + b"ping"


@dataclass(frozen=True)
class Pkt:
    """フレームと、フィルタ言語が約束する意味での属性。"""

    name: str
    frame: bytes  # Ethernet フレーム
    family: int | None = None  # 4 / 6 / None(IP でない)
    l4: str | None = None  # "tcp" "udp" "icmp" "icmp6"。IPv6 拡張ヘッダ経由など「約束の対象外」は None
    src: str | None = None
    dst: str | None = None
    sport: int | None = None
    dport: int | None = None
    first_fragment: bool = True  # False = IPv4 の非先頭フラグメント(ポート情報を持たない)
    arp: bool = False

    @property
    def ip_packet(self) -> bytes:
        """Ethernet ヘッダを除いた部分(RAW_IP 用)。"""
        return self.frame[14:]


def _v4(name: str, proto: int, l4_name: str, l4_bytes: bytes, src: str, dst: str,
        sport: int | None, dport: int | None, **kw: object) -> Pkt:
    first = kw.get("frag_offset", 0) == 0
    return Pkt(
        name, eth(ipv4(l4_bytes, proto, src, dst, **kw), ETH_P_IP),  # type: ignore[arg-type]
        family=4, l4=l4_name, src=src, dst=dst, sport=sport, dport=dport, first_fragment=first,
    )


def _v6(name: str, proto: int, l4_name: str | None, l4_bytes: bytes, src: str, dst: str,
        sport: int | None, dport: int | None) -> Pkt:
    return Pkt(
        name, eth(ipv6(l4_bytes, proto, src, dst), ETH_P_IPV6),
        family=6, l4=l4_name, src=src, dst=dst, sport=sport, dport=dport,
    )


def build_corpus() -> list[Pkt]:
    google6 = "2001:4860:4860::8888"
    # IPv6 拡張ヘッダ(Hop-by-Hop, 8バイト)の後ろに TCP。次ヘッダが直接 TCP ではないので、
    # tcpdump と同じく「tcp にも port にも一致しない」のが仕様。
    hop_by_hop = struct.pack("!BBBBBBBB", TCP, 0, 1, 4, 0, 0, 0, 0)
    return [
        _v4("tcp4_443", TCP, "tcp", tcp(50000, 443), "10.0.0.1", "10.0.0.2", 50000, 443),
        _v4("tcp4_443_rev", TCP, "tcp", tcp(443, 50000), "10.0.0.2", "10.0.0.1", 443, 50000),
        _v4("udp4_dns_q", UDP, "udp", udp(53000, 53), "10.0.0.1", "8.8.8.8", 53000, 53),
        _v4("udp4_dns_r", UDP, "udp", udp(53, 53000), "8.8.8.8", "10.0.0.1", 53, 53000),
        _v4("icmp4", ICMP, "icmp", icmp_echo(), "10.0.0.1", "10.0.0.2", None, None),
        # IP オプション付き(IHL=6): L4 が 4 バイトずれる。ポートを固定オフセットで読むと外れる
        _v4("tcp4_opts", TCP, "tcp", tcp(50000, 8080), "10.0.0.3", "10.0.0.2", 50000, 8080,
            options=b"\x01\x01\x01\x00"),
        # 非先頭フラグメント: 中身は UDP ヘッダに見えるバイト列(ポート 53000→53 に見える)だが、
        # 実際にはポート情報を持たないので、port 53 に一致してはいけない
        _v4("udp4_frag_later", UDP, "udp", udp(53000, 53), "10.0.0.1", "8.8.8.8", None, None,
            frag_offset=185),
        _v4("udp4_frag_first", UDP, "udp", udp(53000, 53), "10.0.0.1", "8.8.8.8", 53000, 53,
            more_fragments=True),
        _v6("tcp6_443", TCP, "tcp", tcp(50000, 443), "2001:db8::1", "2001:db8::2", 50000, 443),
        _v6("udp6_dns", UDP, "udp", udp(53000, 53), "2001:db8::1", google6, 53000, 53),
        _v6("icmp6", ICMPV6, "icmp6", icmp6_echo(), "2001:db8::1", "2001:db8::2", None, None),
        _v6("v6_ext_hdr", HOPOPTS, None, hop_by_hop + tcp(50000, 443), "2001:db8::1", "2001:db8::2",
            None, None),
        Pkt("arp", eth(struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, MAC_SRC, bytes(4), bytes(6),
                                    bytes([10, 0, 0, 2])), ETH_P_ARP), arp=True),
        Pkt("lldp", eth(b"\x02\x07\x04" + bytes(40), 0x88CC)),
    ]


CORPUS: list[Pkt] = build_corpus()
BY_NAME: dict[str, Pkt] = {p.name: p for p in CORPUS}
