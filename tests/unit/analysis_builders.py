"""解析テスト用: パケットを「仕様書の図から手で」組み立てる(int.to_bytes で 1 フィールドずつ、チェックサムも計算する)。

本体(netsentinel.analysis)とも、フィルタ検証用の pktbuilder とも独立している。
"""

from __future__ import annotations

import ipaddress

MAC_A = bytes.fromhex("020000000001")
MAC_B = bytes.fromhex("020000000002")


def be(value: int, size: int) -> bytes:
    return value.to_bytes(size, "big")


def checksum16(data: bytes) -> int:
    """RFC 1071 のインターネットチェックサム(1 の補数和の補数)。本体とは別の書き方。"""
    if len(data) % 2:
        data += b"\0"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ip4(text: str) -> bytes:
    return ipaddress.IPv4Address(text).packed


def ip6(text: str) -> bytes:
    return ipaddress.IPv6Address(text).packed


def ethernet(payload: bytes, ethertype: int, *, vlans: tuple[tuple[int, int, int], ...] = (),
             dst: bytes = MAC_B, src: bytes = MAC_A, pad_to: int = 0) -> bytes:
    """vlans: (TPID, PCP, VID) を外側から。最も外側のタグの TPID が、Ethernet ヘッダの EtherType 欄に入る。"""
    out = dst + src
    types = [tpid for tpid, _p, _v in vlans] + [ethertype]
    out += be(types[0], 2)
    for index, (_tpid, pcp, vid) in enumerate(vlans):
        out += be((pcp << 13) | vid, 2) + be(types[index + 1], 2)
    out += payload
    return out + b"\0" * max(0, pad_to - len(out))


def ipv4(proto: int, payload: bytes, src: str = "10.0.0.1", dst: str = "10.0.0.2", *, ttl: int = 64, ident: int = 0x1234,
         dscp: int = 0, df: bool = False, mf: bool = False, frag_bytes: int = 0, options: bytes = b"",
         total_len: int | None = None, ihl_words: int | None = None, version: int = 4, good_checksum: bool = True) -> bytes:
    assert len(options) % 4 == 0 and frag_bytes % 8 == 0
    ihl_words = 5 + len(options) // 4 if ihl_words is None else ihl_words
    total_len = 20 + len(options) + len(payload) if total_len is None else total_len
    flags_frag = (0x4000 if df else 0) | (0x2000 if mf else 0) | (frag_bytes // 8)
    header = (bytes([(version << 4) | ihl_words, dscp << 2]) + be(total_len, 2) + be(ident, 2) + be(flags_frag, 2)
              + bytes([ttl, proto]) + b"\0\0" + ip4(src) + ip4(dst) + options)
    if good_checksum:
        header = header[:10] + be(checksum16(header), 2) + header[12:]
    return header + payload


def ipv6(nxt: int, payload: bytes, src: str = "2001:db8::1", dst: str = "2001:db8::2", *, hlim: int = 64, tc: int = 0,
         flow: int = 0, plen: int | None = None, version: int = 6) -> bytes:
    plen = len(payload) if plen is None else plen
    first = (version << 28) | (tc << 20) | flow
    return be(first, 4) + be(plen, 2) + bytes([nxt, hlim]) + ip6(src) + ip6(dst) + payload


def pseudo(src: bytes, dst: bytes, proto: int, length: int) -> bytes:
    if len(src) == 4:
        return src + dst + bytes([0, proto]) + be(length, 2)
    return src + dst + be(length, 4) + bytes([0, 0, 0, proto])


def tcp(sport: int, dport: int, *, seq: int = 1000, ack: int = 0, flags: int = 0x02, window: int = 64240,
        payload: bytes = b"", options: bytes = b"", doff_words: int | None = None, src_ip: bytes = b"",
        dst_ip: bytes = b"", urgent: int = 0, good_checksum: bool = True) -> bytes:
    assert len(options) % 4 == 0
    doff_words = 5 + len(options) // 4 if doff_words is None else doff_words
    header = (be(sport, 2) + be(dport, 2) + be(seq, 4) + be(ack, 4) + bytes([doff_words << 4, flags]) + be(window, 2)
              + b"\0\0" + be(urgent, 2) + options)
    segment = header + payload
    if good_checksum and src_ip:
        segment = segment[:16] + be(checksum16(pseudo(src_ip, dst_ip, 6, len(segment)) + segment), 2) + segment[18:]
    return segment


def udp(sport: int, dport: int, payload: bytes = b"", *, length: int | None = None, src_ip: bytes = b"",
        dst_ip: bytes = b"", good_checksum: bool = True) -> bytes:
    length = 8 + len(payload) if length is None else length
    datagram = be(sport, 2) + be(dport, 2) + be(length, 2) + b"\0\0" + payload
    if good_checksum and src_ip:
        value = checksum16(pseudo(src_ip, dst_ip, 17, len(datagram)) + datagram) or 0xFFFF
        datagram = datagram[:6] + be(value, 2) + datagram[8:]
    return datagram


def icmp(icmp_type: int, code: int = 0, rest: bytes = b"\0\0\0\0", payload: bytes = b"", *, src_ip: bytes = b"",
         dst_ip: bytes = b"", v6: bool = False) -> bytes:
    message = bytes([icmp_type, code]) + b"\0\0" + rest + payload
    prefix = pseudo(src_ip, dst_ip, 58, len(message)) if v6 else b""
    return message[:2] + be(checksum16(prefix + message), 2) + message[4:]


def arp(op: int, sender_ip: str, target_ip: str, *, sender_mac: bytes = MAC_A, target_mac: bytes = b"\0" * 6,
        htype: int = 1, ptype: int = 0x0800, hlen: int = 6, plen: int = 4) -> bytes:
    return (be(htype, 2) + be(ptype, 2) + bytes([hlen, plen]) + be(op, 2) + sender_mac + ip4(sender_ip) + target_mac
            + ip4(target_ip))


def v6_ext(header_type: int, next_header: int, *, length_units: int = 0, body: bytes | None = None) -> bytes:
    """Hop-by-Hop / Routing / Destination Options: 次ヘッダ(1) + 長さ(1, 8 バイト単位で最初の 8 を除く) + 本体。"""
    size = (length_units + 1) * 8
    body = (b"\1\4\0\0\0\0" + b"\0" * (size - 8))[: size - 2] if body is None else body
    return bytes([next_header, length_units]) + body


def v6_fragment(next_header: int, offset_bytes: int, more: bool, ident: int = 0xABCDEF01) -> bytes:
    return bytes([next_header, 0]) + be((offset_bytes & 0xFFF8) | int(more), 2) + be(ident, 4)


def v6_ah(next_header: int, length_field: int = 4) -> bytes:
    """Authentication Header: 長さフィールドは 4 バイト単位で、最初の 8 バイトを除く(全体 = (field + 2) * 4 バイト)。"""
    size = (length_field + 2) * 4
    return bytes([next_header, length_field]) + b"\0\0" + be(0x1000, 4) + be(1, 4) + b"\0" * (size - 12)


# ---- よく使う完成品 ----
S4, D4 = ip4("10.0.0.1"), ip4("10.0.0.2")
S6, D6 = ip6("2001:db8::1"), ip6("2001:db8::2")


def tcp4_frame(payload: bytes = b"", *, flags: int = 0x02, options: bytes = b"", pad_to: int = 0, sport: int = 50000,
               dport: int = 443, seq: int = 1000, ack: int = 0, vlans: tuple = ()) -> bytes:
    segment = tcp(sport, dport, seq=seq, ack=ack, flags=flags, payload=payload, options=options, src_ip=S4, dst_ip=D4)
    return ethernet(ipv4(6, segment), 0x0800, pad_to=pad_to, vlans=vlans)


def udp4_frame(payload: bytes = b"", sport: int = 53000, dport: int = 53) -> bytes:
    return ethernet(ipv4(17, udp(sport, dport, payload, src_ip=S4, dst_ip=D4)), 0x0800)


def tcp6_frame(payload: bytes = b"", *, flags: int = 0x10, ext: bytes = b"", first: int = 6) -> bytes:
    segment = tcp(50000, 443, flags=flags, payload=payload, src_ip=S6, dst_ip=D6)
    return ethernet(ipv6(first, ext + segment), 0x86DD)
