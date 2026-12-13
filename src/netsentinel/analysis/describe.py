"""人間向けの表示(1 行の要約、層ごとの詳細、DNS)。CLI と、将来の API / UI が共有する。

ここで作る文字列に、パケットの内容由来の「自由な文字列」が入るのは DNS の名前だけで、それは dns.py の
エスケープ済み。それでも、UI に出すときは HTML エスケープを必ず行うこと。
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime

from netsentinel.analysis.dns import DnsMessage
from netsentinel.analysis.layers import Packet
from netsentinel.core.models import Direction, PacketSummary
from netsentinel.core.models.packet import (
    F_FRAGMENT,
    F_INTERNAL_ERROR,
    F_LATER_FRAGMENT,
    F_MALFORMED,
    F_TRUNCATED,
    F_UNKNOWN_L3,
    PROTO_ICMP,
    PROTO_ICMPV6,
    PROTO_SCTP,
    PROTO_TCP,
    PROTO_UDP,
)

PROTO_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IP", 47: "GRE", 50: "ESP", 51: "AH",
               58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
_TCP_FLAG_NAMES = ((1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG"), (64, "ECE"), (128, "CWR"))
_TCP_FLAG_LETTERS = ((2, "S"), (1, "F"), (4, "R"), (8, "P"), (16, "."), (32, "U"), (64, "E"), (128, "W"))
ICMP4_TYPES = {0: "echo reply", 3: "destination unreachable", 5: "redirect", 8: "echo request",
               11: "time exceeded", 12: "parameter problem", 13: "timestamp request", 14: "timestamp reply"}
ICMP6_TYPES = {1: "destination unreachable", 2: "packet too big", 3: "time exceeded", 4: "parameter problem",
               128: "echo request", 129: "echo reply", 133: "router solicitation", 134: "router advertisement",
               135: "neighbor solicitation", 136: "neighbor advertisement", 137: "redirect"}


def proto_name(proto: int) -> str:
    return PROTO_NAMES.get(proto, f"proto {proto}")


def tcp_flags_names(flags: int) -> str:
    """例: 'SYN|ACK'。フラグなしは '-'。"""
    return "|".join(name for bit, name in _TCP_FLAG_NAMES if flags & bit) or "-"


def tcp_flags_compact(flags: int) -> str:
    """tcpdump 形式: 'S.'(SYN+ACK)、'.'(ACK)、'P.'(PSH+ACK) など。フラグなしは 'none'。"""
    return "".join(letter for bit, letter in _TCP_FLAG_LETTERS if flags & bit) or "none"


def icmp_type_name(proto: int, icmp_type: int) -> str:
    table = ICMP6_TYPES if proto == PROTO_ICMPV6 else ICMP4_TYPES
    return table.get(icmp_type, f"type {icmp_type}")


def format_time(ts_ns: int) -> str:
    return datetime.fromtimestamp(ts_ns / 1e9, tz=UTC).strftime("%H:%M:%S.%f")


def _endpoint(addr: bytes, port: int | None) -> str:
    text = str(ipaddress.ip_address(addr)) if len(addr) in (4, 16) else "?"
    if port is None:
        return text
    return f"[{text}]:{port}" if len(addr) == 16 else f"{text}:{port}"


def format_summary(s: PacketSummary) -> str:
    """tcpdump に似た 1 行。例: `22:13:20.000123 IN  10.0.0.1:50000 > 10.0.0.2:443 TCP [S] seq 1 win 64240 len 0`"""
    direction = {Direction.IN: "IN ", Direction.OUT: "OUT"}.get(s.direction, "---")
    head = f"{format_time(s.ts_ns)} {direction} "
    if s.ip_version:
        ports = s.has_ports
        src = _endpoint(s.src, s.sport if ports else None)
        dst = _endpoint(s.dst, s.dport if ports else None)
        body = f"{src} > {dst} {proto_name(s.proto)}"
        if s.proto == PROTO_TCP and s.payload_off:
            body += f" [{tcp_flags_compact(s.tcp_flags)}] seq {s.tcp_seq} ack {s.tcp_ack} win {s.tcp_window} len {s.payload_len}"
        elif s.proto in (PROTO_UDP, PROTO_SCTP) and s.payload_off:
            body += f" len {s.payload_len}"
        elif s.proto in (PROTO_ICMP, PROTO_ICMPV6) and s.payload_off:
            body += f" {icmp_type_name(s.proto, s.icmp_type)} (code {s.icmp_code})"
        elif s.payload_len:
            body += f" len {s.payload_len}"
    elif s.arp_op:
        spa = _endpoint(s.src, None) if s.src else "?"
        tpa = _endpoint(s.dst, None) if s.dst else "?"
        body = (f"ARP who-has {tpa} tell {spa}" if s.arp_op == 1 else
                f"ARP reply {spa} (to {tpa})" if s.arp_op == 2 else f"ARP op {s.arp_op}")
    else:
        body = f"ethertype 0x{s.ethertype:04x} ({s.wire_len} bytes)" if s.ethertype else f"other frame ({s.wire_len} bytes)"
    notes = []
    if s.vlan >= 0:
        notes.append(f"vlan {s.vlan}")
    if s.flags & F_FRAGMENT:
        notes.append("fragment" + (f" +{s.frag_offset}" if s.flags & F_LATER_FRAGMENT else " (first)"))
    if s.flags & F_TRUNCATED:
        notes.append("truncated")
    if s.flags & F_MALFORMED:
        notes.append("MALFORMED")
    if s.flags & F_INTERNAL_ERROR:
        notes.append("ANALYZER-ERROR")
    if s.flags & F_UNKNOWN_L3 and not s.ethertype:
        notes.append("LLC")
    return head + body + (" {" + ", ".join(notes) + "}" if notes else "")


def _value_text(name: str, value: object) -> str:
    if isinstance(value, bytes):
        if len(value) == 6:  # MAC アドレス(Ethernet の src/dst、ARP の sender_mac/target_mac)
            return ":".join(f"{b:02x}" for b in value)
        if len(value) in (4, 16) and name in ("src", "dst", "sender_ip", "target_ip"):
            return str(ipaddress.ip_address(value))
        return value.hex() or "(なし)"
    if name == "checksum_ok":
        return {True: "正しい", False: "不一致(送信パケットは NIC オフロードで未計算のことがある)",
                None: "検証できない"}[value]  # type: ignore[index]
    if isinstance(value, bool):
        return "はい" if value else "いいえ"
    if name in ("ethertype", "tpid") and isinstance(value, int):
        return f"0x{value:04x}"
    if name == "flags" and isinstance(value, int):
        return f"0x{value:02x} ({tcp_flags_names(value)})"
    if name == "checksum" and isinstance(value, int):
        return f"0x{value:04x}"
    return str(value)


def describe_packet(packet: Packet) -> list[str]:
    """層ごとの詳細を、インデント付きの行にする(パケット詳細表示)。"""
    lines: list[str] = []
    for layer in packet.layers:
        lines.append(f"{layer.name}  [offset {layer.offset}, {layer.length} バイト]")
        for name in layer.__dataclass_fields__:
            if name in ("offset", "length", "name"):
                continue
            value = getattr(layer, name)
            if name == "options" and isinstance(value, tuple):
                for opt in value:
                    shown = f" = {opt.value}" if opt.value is not None else (f" ({opt.data.hex()})" if opt.data else "")
                    lines.append(f"    オプション: {opt.name}{shown}")
                continue
            lines.append(f"    {name}: {_value_text(name, value)}")
    if packet.payload is not None:
        p = packet.payload
        lines.append(f"ペイロード  [offset {p.offset}, 申告 {p.declared_length} バイト、見えている {len(p.data)} バイト]"
                     + (" (キャプチャで切れています)" if p.truncated else ""))
    for issue in packet.issues:
        lines.append(f"注意: {issue}")
    return lines


def format_dns(msg: DnsMessage) -> list[str]:
    kind = "応答" if msg.is_response else "問い合わせ"
    flags = [n for n, on in (("AA", msg.authoritative), ("TC", msg.truncated), ("RD", msg.recursion_desired),
                             ("RA", msg.recursion_available), ("AD", msg.authentic_data),
                             ("CD", msg.checking_disabled), ("DO", msg.dnssec_ok)) if on]
    lines = [f"DNS {kind} id=0x{msg.id:04x} {msg.opcode_name} {msg.rcode_name} flags=[{' '.join(flags)}]"
             + (f" edns={msg.edns_udp_size}" if msg.edns_udp_size is not None else "")]
    for q in msg.questions:
        lines.append(f"    Q  {q.name} {q.type_name}")
    for title, records in (("AN", msg.answers), ("NS", msg.authority), ("AR", msg.additional)):
        for r in records:
            if r.rtype == 41:
                continue
            value = " ".join(r.value) if isinstance(r.value, tuple) else (r.value if r.value is not None else r.rdata.hex())
            lines.append(f"    {title} {r.name} {r.type_name} ttl={r.ttl} {value}")
    for issue in msg.issues:
        lines.append(f"    注意: {issue}")
    return lines
