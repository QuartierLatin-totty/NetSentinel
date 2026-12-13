"""ホットパス: RawFrame → PacketSummary。1 パケットあたり数 µs で、例外を外に出さない。

方針(dissect.py の層ごとの解析と、ここの一枚岩の解析は、別々に書いた2つの実装で、テストで全フィールドを突き合わせている)

  * 解析は「見えるところまで」で、見えないことは例外ではなくフラグで表す。
      キャプチャ(snaplen)が読みたいヘッダの途中で切れていた → F_TRUNCATED
      ヘッダの値が矛盾している                               → F_MALFORMED
    L4 ヘッダが最小サイズに満たなければ、L4 のフィールドは一切入れない(「半分だけ読めた」状態を作らない)。
  * バイト数(payload_len)は、キャプチャ長ではなく IP ヘッダの長さフィールドから求める。
    snaplen で切れていても、元の長さが分かる。Ethernet のパディング(最小フレーム長 60B)も数えない。
  * IPv4 の total_length=0(TSO など)は、フレーム長から求める(F_LEN_FROM_WIRE)。
  * IPv6 は拡張ヘッダをたどって L4 に到達する(BPF コンパイラは tcpdump と同じく、たどらない)。
    たどる途中で切れた/不正だった場合、proto は「たどり着けた最後のヘッダの種別」(F_TRUNCATED / F_MALFORMED 付き)。
  * 先頭でないフラグメントは、L4 ヘッダを含まない: ポートなどは 0、payload_off はフラグメントのデータの先頭。
  * 解析器自身が例外を出した場合も、パケットを落とさず F_MALFORMED | F_INTERNAL_ERROR 付きの最小の要約を返す。
    攻撃者が作れる入力で、解析が止まることだけは避けるため(テストでは、このフラグが立たないことを確認する)。

速度のための作り: struct は事前コンパイル、関数呼び出しと属性アクセスを最小限に、PacketSummary は位置引数で一度に作る。
"""

from __future__ import annotations

import struct

from netsentinel.core.models import LinkType, PacketSummary, RawFrame
from netsentinel.core.models.packet import (
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
    F_FRAGMENT,
    F_INTERNAL_ERROR,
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

_VLAN_TYPES = frozenset((0x8100, 0x88A8, 0x9100))
_MAX_VLAN_TAGS = 4
# IPv6 拡張ヘッダ: 長さの単位が「8 バイト単位(最初の 8 バイトを除く)」のもの
_V6_EXT_8 = frozenset((0, 43, 60, 135, 139, 140))  # Hop-by-Hop, Routing, Destination Options, Mobility, HIP, Shim6
_V6_FRAGMENT, _V6_AH, _V6_NO_NEXT = 44, 51, 59
_MAX_V6_EXT_HEADERS = 8

_ETH = struct.Struct("!6s6sH")
_U16 = struct.Struct("!H")
_IP4_LEN_ID_FRAG = struct.Struct("!HHH")  # total_length, identification, flags+fragment offset(オフセット 2 から)
_IP6_PLEN = struct.Struct("!H")
_TCP_PORTS_SEQ_ACK = struct.Struct("!HHII")  # sport, dport, seq, ack(オフセット 0 から 12 バイト)
_TCP_FLAGS_WIN = struct.Struct("!BBH")  # data offset の上位ビットを含む 1 バイト, flags, window(オフセット 12 から)
_PORTS = struct.Struct("!HH")
_UDP_LEN = struct.Struct("!H")
_ARP = struct.Struct("!HHBBH6s4s6s4s")


def summarize(frame: RawFrame) -> PacketSummary:
    """1 フレームを要約する。例外は出さない(出た場合は F_INTERNAL_ERROR 付きの最小の要約)。"""
    try:
        return _summarize(frame, frame.data)
    except Exception:  # noqa: BLE001 - 攻撃者が作れる入力で解析を止めないための最後の砦
        return PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, len(frame.data),
                             flags=F_MALFORMED | F_INTERNAL_ERROR)


def summarize_batch(frames: tuple[RawFrame, ...] | list[RawFrame]) -> list[PacketSummary]:
    return [summarize(f) for f in frames]


def _summarize(frame: RawFrame, data: bytes) -> PacketSummary:
    n = len(data)
    if frame.link_type is LinkType.RAW_IP:
        if n < 1:
            return _bare(frame, n, F_TRUNCATED)
        version = data[0] >> 4
        if version == 4:
            return _ipv4(frame, data, n, 0, b"", b"", -1, ETHERTYPE_IPV4)
        if version == 6:
            return _ipv6(frame, data, n, 0, b"", b"", -1, ETHERTYPE_IPV6)
        return _bare(frame, n, F_MALFORMED | F_UNKNOWN_L3)

    if n < 14:
        return _bare(frame, n, F_TRUNCATED)
    eth_dst, eth_src, et = _ETH.unpack_from(data, 0)
    off = 14
    vlan = -1
    if et in _VLAN_TYPES:
        for _ in range(_MAX_VLAN_TAGS):
            if n < off + 4:
                return _bare(frame, n, F_TRUNCATED, eth_src, eth_dst, vlan)
            tci, et = _U16.unpack_from(data, off)[0], _U16.unpack_from(data, off + 2)[0]
            if vlan < 0:
                vlan = tci & 0x0FFF
            off += 4
            if et not in _VLAN_TYPES:
                break
        else:
            return _bare(frame, n, F_MALFORMED | F_UNKNOWN_L3, eth_src, eth_dst, vlan)  # タグが多すぎる

    if et == ETHERTYPE_IPV4:
        return _ipv4(frame, data, n, off, eth_src, eth_dst, vlan, et)
    if et == ETHERTYPE_IPV6:
        return _ipv6(frame, data, n, off, eth_src, eth_dst, vlan, et)
    if et == ETHERTYPE_ARP:
        return _arp(frame, data, n, off, eth_src, eth_dst, vlan)
    # 0x0600 未満は EtherType でなく 802.3 の長さフィールド(LLC: STP など)。値は意味を持たないので 0 にする
    return _bare(frame, n, F_UNKNOWN_L3, eth_src, eth_dst, vlan, et if et >= 0x0600 else 0)


def _bare(frame: RawFrame, n: int, flags: int, eth_src: bytes = b"", eth_dst: bytes = b"", vlan: int = -1,
          ethertype: int = 0, **fields: int | bytes) -> PacketSummary:
    """L3 以降の情報がない(または読めない)要約。"""
    return PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, n, eth_src, eth_dst, vlan,
                         ethertype, flags=flags, **fields)  # type: ignore[arg-type]


def _arp(frame: RawFrame, data: bytes, n: int, off: int, eth_src: bytes, eth_dst: bytes, vlan: int) -> PacketSummary:
    if n < off + 28:
        return _bare(frame, n, F_TRUNCATED, eth_src, eth_dst, vlan, ETHERTYPE_ARP)
    htype, ptype, hlen, plen, op, _sha, spa, _tha, tpa = _ARP.unpack_from(data, off)
    if htype != 1 or ptype != ETHERTYPE_IPV4 or hlen != 6 or plen != 4:
        return _bare(frame, n, F_MALFORMED, eth_src, eth_dst, vlan, ETHERTYPE_ARP, arp_op=op)  # IPv4 over Ethernet 以外
    return _bare(frame, n, 0, eth_src, eth_dst, vlan, ETHERTYPE_ARP, src=spa, dst=tpa, arp_op=op)


# ------------------------------------------------------------------ IPv4


def _ipv4(frame: RawFrame, data: bytes, n: int, off: int, eth_src: bytes, eth_dst: bytes, vlan: int,
          et: int) -> PacketSummary:
    if n < off + 20:
        return _bare(frame, n, F_TRUNCATED, eth_src, eth_dst, vlan, et)
    b0 = data[off]
    if b0 >> 4 != 4:
        return _bare(frame, n, F_MALFORMED, eth_src, eth_dst, vlan, et)  # EtherType は IPv4 なのにバージョンが違う
    ihl = (b0 & 15) * 4
    tot_len, _ident, frag = _IP4_LEN_ID_FRAG.unpack_from(data, off + 2)
    ttl = data[off + 8]
    proto = data[off + 9]
    src = data[off + 12:off + 16]
    dst = data[off + 16:off + 20]
    flags = 0

    if tot_len == 0:  # TSO などで 0 のことがある: フレーム長から求める
        tot_len = frame.wire_len - off
        flags |= F_LEN_FROM_WIRE
    elif tot_len > frame.wire_len - off:
        flags |= F_MALFORMED  # 「このパケットは tot_len バイトある」と言いつつ、実際のフレームはそれより短い
    frag_off = 0
    if frag & 0x3FFF:  # MF(0x2000)か、オフセットが 0 でない
        flags |= F_FRAGMENT
        frag_off = (frag & 0x1FFF) * 8
        if frag_off:
            flags |= F_LATER_FRAGMENT

    if ihl < 20 or tot_len < ihl:
        return PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, n, eth_src, eth_dst, vlan,
                             et, 4, src, dst, proto, ttl, flags=flags | F_MALFORMED, frag_offset=frag_off)
    l4 = off + ihl
    if n < l4:  # IP オプションの途中で切れている
        return PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, n, eth_src, eth_dst, vlan,
                             et, 4, src, dst, proto, ttl, flags=flags | F_TRUNCATED, frag_offset=frag_off)
    return _finish(frame, data, n, eth_src, eth_dst, vlan, et, 4, src, dst, proto, ttl, l4, tot_len - ihl, flags, frag_off)


# ------------------------------------------------------------------ IPv6


def _ipv6(frame: RawFrame, data: bytes, n: int, off: int, eth_src: bytes, eth_dst: bytes, vlan: int,
          et: int) -> PacketSummary:
    if n < off + 40:
        return _bare(frame, n, F_TRUNCATED, eth_src, eth_dst, vlan, et)
    if data[off] >> 4 != 6:
        return _bare(frame, n, F_MALFORMED, eth_src, eth_dst, vlan, et)
    plen = _IP6_PLEN.unpack_from(data, off + 4)[0]
    nxt = data[off + 6]
    hlim = data[off + 7]
    src = data[off + 8:off + 24]
    dst = data[off + 24:off + 40]
    flags = 0
    if plen == 0 and nxt == 0:  # Hop-by-Hop で始まる長さ 0 はジャンボペイロードの可能性: フレーム長から求める
        plen = frame.wire_len - off - 40
        flags |= F_LEN_FROM_WIRE
    elif plen > frame.wire_len - off - 40:
        flags |= F_MALFORMED

    pos = off + 40
    frag_off = 0
    ext_count = 0
    while nxt in _V6_EXT_8 or nxt == _V6_FRAGMENT or nxt == _V6_AH:
        if ext_count == _MAX_V6_EXT_HEADERS:
            flags |= F_MALFORMED  # 拡張ヘッダが多すぎる(通常は高々数個。検知回避・リソース消費の手口)
            return PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, n, eth_src, eth_dst,
                                 vlan, et, 6, src, dst, nxt, hlim, flags=flags, frag_offset=frag_off)
        ext_count += 1
        if n < pos + 8:  # 次ヘッダと長さが読めない(AH も最低 8 バイト)
            return PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, n, eth_src, eth_dst,
                                 vlan, et, 6, src, dst, nxt, hlim, flags=flags | F_TRUNCATED, frag_offset=frag_off)
        following = data[pos]
        if nxt == _V6_FRAGMENT:
            fo = _U16.unpack_from(data, pos + 2)[0]
            if (fo & 0xFFF8) or (fo & 1):  # オフセットが 0 でない、または M フラグが立っている → 本物のフラグメント
                flags |= F_FRAGMENT
                frag_off = fo & 0xFFF8
                if frag_off:
                    flags |= F_LATER_FRAGMENT
            size = 8
        elif nxt == _V6_AH:
            size = (data[pos + 1] + 2) * 4
        else:
            size = (data[pos + 1] + 1) * 8
        if n < pos + size:  # 拡張ヘッダの途中で切れている
            return PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, n, eth_src, eth_dst,
                                 vlan, et, 6, src, dst, nxt, hlim, flags=flags | F_TRUNCATED, frag_offset=frag_off)
        pos += size
        nxt = following

    ip_payload = plen - (pos - off - 40)
    if ip_payload < 0:
        return PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, n, eth_src, eth_dst, vlan,
                             et, 6, src, dst, nxt, hlim, flags=flags | F_MALFORMED, frag_offset=frag_off)
    return _finish(frame, data, n, eth_src, eth_dst, vlan, et, 6, src, dst, nxt, hlim, pos, ip_payload, flags, frag_off)


# ------------------------------------------------------------------ L4


def _finish(frame: RawFrame, data: bytes, n: int, eth_src: bytes, eth_dst: bytes, vlan: int, et: int, ipv: int,
            src: bytes, dst: bytes, proto: int, ttl: int, l4: int, ip_payload: int, flags: int,
            frag_off: int) -> PacketSummary:
    """L3 ヘッダを読み終えた後: l4 = L3 ペイロードの先頭、ip_payload = その長さ。L4 を解析して要約を完成させる。"""
    sport = dport = tcp_flags = seq = ack = win = icmp_type = icmp_code = 0

    if flags & F_LATER_FRAGMENT:
        poff, plen_ = l4, ip_payload  # フラグメントの途中: L4 ヘッダはない
    elif proto == PROTO_TCP:
        if n < l4 + 20:
            flags |= F_TRUNCATED
            poff = plen_ = 0
        else:
            sport, dport, seq, ack = _TCP_PORTS_SEQ_ACK.unpack_from(data, l4)
            doff_byte, tcp_flags, win = _TCP_FLAGS_WIN.unpack_from(data, l4 + 12)
            hdr = (doff_byte >> 4) * 4
            if hdr < 20:
                flags |= F_MALFORMED
                hdr = 20  # 不正な値なので、最小サイズとして扱う
            if hdr > ip_payload:
                flags |= F_MALFORMED
                poff, plen_ = l4 + hdr, 0
            else:
                poff, plen_ = l4 + hdr, ip_payload - hdr
    elif proto == PROTO_UDP:
        if n < l4 + 8:
            flags |= F_TRUNCATED
            poff = plen_ = 0
        else:
            sport, dport = _PORTS.unpack_from(data, l4)
            ulen = _UDP_LEN.unpack_from(data, l4 + 4)[0]
            if 8 <= ulen <= ip_payload:
                plen_ = ulen - 8
            else:
                flags |= F_MALFORMED  # UDP 長が 8 未満、または IP ペイロードより大きい
                plen_ = ip_payload - 8 if ip_payload > 8 else 0
            poff = l4 + 8
    elif proto == PROTO_ICMP or proto == PROTO_ICMPV6:
        if n < l4 + 8:
            flags |= F_TRUNCATED
            poff = plen_ = 0
        else:
            icmp_type = data[l4]
            icmp_code = data[l4 + 1]
            poff, plen_ = l4 + 8, ip_payload - 8 if ip_payload > 8 else 0
    elif proto == PROTO_SCTP:
        if n < l4 + 12:
            flags |= F_TRUNCATED
            poff = plen_ = 0
        else:
            sport, dport = _PORTS.unpack_from(data, l4)
            poff, plen_ = l4 + 12, ip_payload - 12 if ip_payload > 12 else 0
    elif proto == _V6_NO_NEXT:
        poff, plen_ = l4, 0
    else:
        poff, plen_ = l4, ip_payload  # 他のプロトコル(GRE, ESP, OSPF …)は、L3 ペイロードをそのまま持ち主に渡す

    return PacketSummary(frame.ts_ns, frame.direction, frame.ifindex, frame.wire_len, n, eth_src, eth_dst, vlan, et,
                         ipv, src, dst, proto, ttl, sport, dport, tcp_flags, seq, ack, win, poff, plen_,
                         icmp_type, icmp_code, 0, frag_off, flags)
