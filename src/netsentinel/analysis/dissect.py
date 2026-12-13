"""dissect(): 1 パケットを層ごとに詳しく解析する(パケット詳細表示用。必要な 1 パケットだけに使う)。

summarize.py(ホットパス)とは別の書き方の、第二の実装。層ごとにオブジェクトを作り、そこから
PacketSummary を組み立てる。同じ入力に対して `dissect(f).summary == summarize(f)` が常に成り立つことを、
テスト(手組みのパケット、全長の切り詰め、ランダムな破損)で確認している。つまり、2つの実装が互いの検算になる。

ホットパスにない仕事: ヘッダの全フィールド、TCP オプション、チェックサム検証、層ごとのバイト範囲、人間向けの問題点の一覧。
チェックサムは、パケット全体がキャプチャされていて、フラグメントでないときだけ検証する(それ以外は None)。
注意: 自分が送信したパケットは、NIC のオフロードでチェックサムが未計算(不一致に見える)のことがある。
"""

from __future__ import annotations

import struct

from netsentinel.analysis.layers import (
    ArpLayer,
    EthernetLayer,
    IcmpLayer,
    Ipv4Layer,
    Ipv6ExtLayer,
    Ipv6Layer,
    Layer,
    Packet,
    Payload,
    SctpLayer,
    TcpLayer,
    TcpOption,
    UdpLayer,
    VlanLayer,
)
from netsentinel.core.models import LinkType, PacketSummary, RawFrame
from netsentinel.core.models.packet import (
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
    F_FRAGMENT,
    F_LATER_FRAGMENT,
    F_LEN_FROM_WIRE,
    F_MALFORMED,
    F_TRUNCATED,
    F_UNKNOWN_L3,
    PROTO_ICMP,
    PROTO_ICMPV6,
    PROTO_SCTP,
    PROTO_TCP,
    PROTO_UDP,
)

VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)
MAX_VLAN_TAGS = 4
MAX_V6_EXT_HEADERS = 8
V6_EXT_NAMES = {0: "Hop-by-Hop", 43: "Routing", 44: "Fragment", 51: "AH", 60: "Destination Options",
                135: "Mobility", 139: "HIP", 140: "Shim6"}
TCP_OPTION_NAMES = {0: "EOL", 1: "NOP", 2: "MSS", 3: "Window Scale", 4: "SACK Permitted", 5: "SACK", 8: "Timestamps"}


# ------------------------------------------------------------------ チェックサム


def _word_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    return sum(struct.unpack(f"!{len(data) // 2}H", data))


def internet_checksum_ok(data: bytes, initial: int = 0) -> bool:
    """RFC 1071: チェックサム欄を含めた全体の 16 ビット 1 の補数和が 0xFFFF になれば正しい。"""
    total = initial + _word_sum(data)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def _pseudo_header_sum(version: int, src: bytes, dst: bytes, proto: int, length: int) -> int:
    if version == 4:
        return _word_sum(src + dst + bytes([0, proto]) + struct.pack("!H", length))
    return _word_sum(src + dst + struct.pack("!I", length) + bytes([0, 0, 0, proto]))


# ------------------------------------------------------------------ 本体


class _State:
    """解析の途中経過。層のリストと、PacketSummary の各フィールド(後で summary を作る材料)。"""

    def __init__(self, frame: RawFrame) -> None:
        self.frame = frame
        self.data = frame.data
        self.n = len(frame.data)
        self.layers: list[Layer] = []
        self.issues: list[str] = []
        self.flags = 0
        self.s: dict[str, object] = {}
        self.payload_at: tuple[int, int] | None = None  # (offset, declared_length)

    def issue(self, flag: int, text: str) -> None:
        self.flags |= flag
        self.issues.append(text)


def dissect(frame: RawFrame) -> Packet:
    """1 フレームを層ごとに解析する。入力が壊れていても例外は出さず、issues とフラグに記録する。"""
    st = _State(frame)
    _link(st)
    payload = None
    if st.payload_at is not None:
        off, declared = st.payload_at
        payload = Payload(off, declared, st.data[off:off + declared])
        st.s["payload_off"] = off
        st.s["payload_len"] = declared
    summary = PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, st.n, flags=st.flags,
                            **st.s)  # type: ignore[arg-type]
    return Packet(frame=frame, layers=tuple(st.layers), payload=payload, issues=tuple(st.issues), summary=summary,
                  flags=st.flags)


def _link(st: _State) -> None:
    data, n = st.data, st.n
    if st.frame.link_type is LinkType.RAW_IP:
        if n < 1:
            st.issue(F_TRUNCATED, "空のフレーム")
            return
        version = data[0] >> 4
        if version in (4, 6):
            (_ipv4 if version == 4 else _ipv6)(st, 0, ETHERTYPE_IPV4 if version == 4 else ETHERTYPE_IPV6)
        else:
            st.issue(F_MALFORMED | F_UNKNOWN_L3, f"IP バージョンが不正です: {version}")
        return

    if n < 14:
        st.issue(F_TRUNCATED, f"Ethernet ヘッダが途中で切れています({n}/14 バイト)")
        return
    dst, src = data[0:6], data[6:12]
    ethertype = int.from_bytes(data[12:14], "big")
    st.layers.append(EthernetLayer(0, 14, dst, src, ethertype))
    st.s.update(eth_src=src, eth_dst=dst)
    pos = 14
    tags = 0
    while ethertype in VLAN_TPIDS:
        if tags == MAX_VLAN_TAGS:
            st.issue(F_MALFORMED | F_UNKNOWN_L3, "VLAN タグが多すぎます")
            return
        if n < pos + 4:
            st.issue(F_TRUNCATED, "VLAN タグが途中で切れています")
            return
        tci = int.from_bytes(data[pos:pos + 2], "big")
        inner = int.from_bytes(data[pos + 2:pos + 4], "big")
        st.layers.append(VlanLayer(pos, 4, ethertype, tci >> 13, (tci >> 12) & 1, tci & 0x0FFF, inner))
        if tags == 0:
            st.s["vlan"] = tci & 0x0FFF
        tags += 1
        ethertype = inner
        pos += 4

    if ethertype == ETHERTYPE_IPV4:
        _ipv4(st, pos, ethertype)
    elif ethertype == ETHERTYPE_IPV6:
        _ipv6(st, pos, ethertype)
    elif ethertype == ETHERTYPE_ARP:
        _arp(st, pos)
    else:
        st.flags |= F_UNKNOWN_L3
        if ethertype >= 0x0600:
            st.s["ethertype"] = ethertype
            st.issues.append(f"未対応の EtherType: 0x{ethertype:04x}")
        else:
            st.issues.append("802.3 長さ形式のフレーム(LLC など)。EtherType を持たないので、これ以上は解析しません")


def _arp(st: _State, pos: int) -> None:
    st.s["ethertype"] = ETHERTYPE_ARP
    if st.n < pos + 28:
        st.issue(F_TRUNCATED, "ARP が途中で切れています")
        return
    d = st.data
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", d[pos:pos + 8])
    sha, spa, tha, tpa = d[pos + 8:pos + 14], d[pos + 14:pos + 18], d[pos + 18:pos + 24], d[pos + 24:pos + 28]
    st.layers.append(ArpLayer(pos, 28, op, sha, spa, tha, tpa))
    st.s["arp_op"] = op
    if (htype, ptype, hlen, plen) != (1, ETHERTYPE_IPV4, 6, 4):
        st.issue(F_MALFORMED, "ARP が IPv4 over Ethernet ではありません")
        return
    st.s.update(src=spa, dst=tpa)


# ------------------------------------------------------------------ IPv4


def _ipv4(st: _State, off: int, ethertype: int) -> None:
    d, n = st.data, st.n
    st.s["ethertype"] = ethertype
    if n < off + 20:
        st.issue(F_TRUNCATED, "IPv4 ヘッダが途中で切れています")
        return
    version, ihl_words = d[off] >> 4, d[off] & 15
    if version != 4:
        st.issue(F_MALFORMED, f"EtherType は IPv4 ですがバージョンが {version} です")
        return
    ihl = ihl_words * 4
    tos = d[off + 1]
    total, ident, frag = struct.unpack("!HHH", d[off + 2:off + 8])
    ttl, proto, checksum = d[off + 8], d[off + 9], int.from_bytes(d[off + 10:off + 12], "big")
    src, dst = d[off + 12:off + 16], d[off + 16:off + 20]
    st.s.update(ip_version=4, src=src, dst=dst, proto=proto, ttl=ttl)

    if total == 0:
        total = st.frame.wire_len - off
        st.flags |= F_LEN_FROM_WIRE
        st.issues.append("IP 全長が 0(TSO など)。フレーム長から求めました")
    elif total > st.frame.wire_len - off:
        st.issue(F_MALFORMED, f"IP 全長({total})が実際のフレームより大きいです")
    more, dont = bool(frag & 0x2000), bool(frag & 0x4000)
    frag_off = 0
    if frag & 0x3FFF:
        st.flags |= F_FRAGMENT
        frag_off = (frag & 0x1FFF) * 8
        st.s["frag_offset"] = frag_off
        if frag_off:
            st.flags |= F_LATER_FRAGMENT

    header_end = min(off + max(ihl, 20), n)
    options = d[off + 20:off + ihl] if ihl > 20 else b""
    ok = None
    if ihl >= 20 and n >= off + ihl:
        ok = internet_checksum_ok(d[off:off + ihl])
    st.layers.append(Ipv4Layer(off, header_end - off, version, ihl, tos >> 2, tos & 3, total, ident, dont, more,
                               frag_off, ttl, proto, checksum, ok, src, dst, options))
    if ihl < 20 or total < ihl:
        st.issue(F_MALFORMED, f"IPv4 のヘッダ長または全長が不正です(ihl={ihl}, total={total})")
        return
    if n < off + ihl:
        st.issue(F_TRUNCATED, "IPv4 オプションの途中で切れています")
        return
    _l4(st, 4, off + ihl, total - ihl, proto, src, dst, off + total)


# ------------------------------------------------------------------ IPv6


def _ipv6(st: _State, off: int, ethertype: int) -> None:
    d, n = st.data, st.n
    st.s["ethertype"] = ethertype
    if n < off + 40:
        st.issue(F_TRUNCATED, "IPv6 ヘッダが途中で切れています")
        return
    if d[off] >> 4 != 6:
        st.issue(F_MALFORMED, f"EtherType は IPv6 ですがバージョンが {d[off] >> 4} です")
        return
    first = int.from_bytes(d[off:off + 4], "big")
    plen = int.from_bytes(d[off + 4:off + 6], "big")
    nxt, hlim = d[off + 6], d[off + 7]
    src, dst = d[off + 8:off + 24], d[off + 24:off + 40]
    st.layers.append(Ipv6Layer(off, 40, (first >> 20) & 0xFF, first & 0xFFFFF, plen, nxt, hlim, src, dst))
    st.s.update(ip_version=6, src=src, dst=dst, ttl=hlim, proto=nxt)
    if plen == 0 and nxt == 0:
        plen = st.frame.wire_len - off - 40
        st.flags |= F_LEN_FROM_WIRE
        st.issues.append("IPv6 ペイロード長が 0(ジャンボの可能性)。フレーム長から求めました")
    elif plen > st.frame.wire_len - off - 40:
        st.issue(F_MALFORMED, f"IPv6 ペイロード長({plen})が実際のフレームより大きいです")

    pos = off + 40
    count = 0
    while nxt in V6_EXT_NAMES:
        if count == MAX_V6_EXT_HEADERS:
            st.issue(F_MALFORMED, "拡張ヘッダが多すぎます")
            return
        count += 1
        if st.n < pos + 8:
            st.issue(F_TRUNCATED, "IPv6 拡張ヘッダが途中で切れています")
            return
        following = d[pos]
        frag_off, more, ident = 0, False, 0
        if nxt == 44:
            fo = int.from_bytes(d[pos + 2:pos + 4], "big")
            frag_off, more, ident = fo & 0xFFF8, bool(fo & 1), int.from_bytes(d[pos + 4:pos + 8], "big")
            size = 8
            if frag_off or more:
                st.flags |= F_FRAGMENT
                st.s["frag_offset"] = frag_off
                if frag_off:
                    st.flags |= F_LATER_FRAGMENT
        elif nxt == 51:
            size = (d[pos + 1] + 2) * 4
        else:
            size = (d[pos + 1] + 1) * 8
        if st.n < pos + size:
            st.layers.append(Ipv6ExtLayer(pos, st.n - pos, nxt, following, frag_off, more, ident,
                                          f"IPv6 {V6_EXT_NAMES[nxt]}"))
            st.issue(F_TRUNCATED, f"IPv6 {V6_EXT_NAMES[nxt]} ヘッダが途中で切れています")
            return
        st.layers.append(Ipv6ExtLayer(pos, size, nxt, following, frag_off, more, ident, f"IPv6 {V6_EXT_NAMES[nxt]}"))
        pos += size
        nxt = following
        st.s["proto"] = nxt

    ip_payload = plen - (pos - off - 40)
    if ip_payload < 0:
        st.issue(F_MALFORMED, "IPv6 拡張ヘッダの長さがペイロード長を超えています")
        return
    _l4(st, 6, pos, ip_payload, nxt, src, dst, off + 40 + plen)


# ------------------------------------------------------------------ L4


def _l4(st: _State, ipv: int, l4: int, ip_payload: int, proto: int, src: bytes, dst: bytes, datagram_end: int) -> None:
    d, n = st.data, st.n
    complete = n >= datagram_end and not st.flags & (F_FRAGMENT | F_TRUNCATED)  # チェックサムを検証できる条件
    segment = d[l4:l4 + ip_payload]

    def l4_ok(pseudo: bool, checksum_at: int) -> bool | None:
        if not complete or len(segment) < ip_payload or checksum_at + 2 > len(segment):
            return None
        initial = _pseudo_header_sum(ipv, src, dst, proto, ip_payload) if pseudo else 0
        return internet_checksum_ok(segment, initial)

    if st.flags & F_LATER_FRAGMENT:
        st.payload_at = (l4, ip_payload)
        st.issues.append("先頭でないフラグメントです(L4 ヘッダを含みません)")
        return

    if proto == PROTO_TCP:
        if n < l4 + 20:
            st.issue(F_TRUNCATED, "TCP ヘッダが途中で切れています")
            return
        sport, dport, seq, ack = struct.unpack("!HHII", d[l4:l4 + 12])
        hdr = (d[l4 + 12] >> 4) * 4
        flags, window, checksum, urgent = d[l4 + 13], *struct.unpack("!HHH", d[l4 + 14:l4 + 20])
        if hdr < 20:
            st.issue(F_MALFORMED, f"TCP ヘッダ長が不正です({hdr})")
            hdr = 20
        options = _tcp_options(d[l4 + 20:min(l4 + hdr, n)], st)
        st.layers.append(TcpLayer(l4, min(hdr, n - l4), sport, dport, seq, ack, hdr, flags, window, checksum,
                                  l4_ok(True, 16), urgent, options))
        st.s.update(sport=sport, dport=dport, tcp_flags=flags, tcp_seq=seq, tcp_ack=ack, tcp_window=window)
        if hdr > ip_payload:
            st.issue(F_MALFORMED, "TCP ヘッダ長が IP ペイロードを超えています")
            st.payload_at = (l4 + hdr, 0)
        else:
            st.payload_at = (l4 + hdr, ip_payload - hdr)
    elif proto == PROTO_UDP:
        if n < l4 + 8:
            st.issue(F_TRUNCATED, "UDP ヘッダが途中で切れています")
            return
        sport, dport, ulen, checksum = struct.unpack("!HHHH", d[l4:l4 + 8])
        ok = l4_ok(True, 6) if (checksum != 0 or ipv == 6) else None
        st.layers.append(UdpLayer(l4, 8, sport, dport, ulen, checksum, ok))
        st.s.update(sport=sport, dport=dport)
        if 8 <= ulen <= ip_payload:
            st.payload_at = (l4 + 8, ulen - 8)
        else:
            st.issue(F_MALFORMED, f"UDP 長({ulen})が不正です(IP ペイロード {ip_payload})")
            st.payload_at = (l4 + 8, max(ip_payload - 8, 0))
    elif proto in (PROTO_ICMP, PROTO_ICMPV6):
        if n < l4 + 8:
            st.issue(F_TRUNCATED, "ICMP ヘッダが途中で切れています")
            return
        icmp_type, code = d[l4], d[l4 + 1]
        checksum = int.from_bytes(d[l4 + 2:l4 + 4], "big")
        st.layers.append(IcmpLayer(l4, 8, 4 if proto == PROTO_ICMP else 6, icmp_type, code, checksum,
                                   l4_ok(proto == PROTO_ICMPV6, 2), d[l4 + 4:l4 + 8],
                                   "ICMP" if proto == PROTO_ICMP else "ICMPv6"))
        st.s.update(icmp_type=icmp_type, icmp_code=code)
        st.payload_at = (l4 + 8, max(ip_payload - 8, 0))
    elif proto == PROTO_SCTP:
        if n < l4 + 12:
            st.issue(F_TRUNCATED, "SCTP ヘッダが途中で切れています")
            return
        sport, dport, vtag, checksum = struct.unpack("!HHII", d[l4:l4 + 12])
        st.layers.append(SctpLayer(l4, 12, sport, dport, vtag, checksum))
        st.s.update(sport=sport, dport=dport)
        st.payload_at = (l4 + 12, max(ip_payload - 12, 0))
    elif proto == 59:  # IPv6 No Next Header
        st.payload_at = (l4, 0)
    else:
        st.payload_at = (l4, ip_payload)


def _tcp_options(raw: bytes, st: _State) -> tuple[TcpOption, ...]:
    out: list[TcpOption] = []
    pos = 0
    while pos < len(raw):
        kind = raw[pos]
        name = TCP_OPTION_NAMES.get(kind, f"kind {kind}")
        if kind == 0:  # EOL: 以降はパディング
            out.append(TcpOption(0, name, b""))
            break
        if kind == 1:
            out.append(TcpOption(1, name, b""))
            pos += 1
            continue
        if pos + 1 >= len(raw) or raw[pos + 1] < 2 or pos + raw[pos + 1] > len(raw):
            st.issues.append(f"TCP オプション(kind {kind})の長さが不正です")
            break
        length = raw[pos + 1]
        body = raw[pos + 2:pos + length]
        value: object = None
        if kind == 2 and len(body) == 2:
            value = int.from_bytes(body, "big")
        elif kind == 3 and len(body) == 1:
            value = body[0]
        elif kind == 8 and len(body) == 8:
            value = struct.unpack("!II", body)
        elif kind == 5 and len(body) % 8 == 0 and body:
            value = tuple(struct.unpack("!II", body[i:i + 8]) for i in range(0, len(body), 8))
        out.append(TcpOption(kind, name, body, value))  # type: ignore[arg-type]
        pos += length
    return tuple(out)
