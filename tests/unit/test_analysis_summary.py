"""summarize(ホットパス)のテスト。期待値は、手組みのパケット(analysis_builders)と、仕様書から人間が書き下した値。"""

from __future__ import annotations

import pytest
from analysis_builders import (
    D4, D6, MAC_A, MAC_B, S4, S6, arp, be, ethernet, icmp, ipv4, ipv6, tcp, tcp4_frame, tcp6_frame, udp,
    udp4_frame, v6_ah, v6_ext, v6_fragment,
)

from netsentinel.analysis import dissect, summarize
from netsentinel.core.models import Direction, LinkType, PacketSummary, RawFrame
from netsentinel.core.models.packet import (
    F_FRAGMENT, F_INTERNAL_ERROR, F_LATER_FRAGMENT, F_LEN_FROM_WIRE, F_MALFORMED, F_TRUNCATED, F_UNKNOWN_L3,
)

TS = 1_700_000_000_123_456_789


def frame_of(data: bytes, *, wire_len: int | None = None, link: LinkType = LinkType.ETHERNET,
             direction: Direction = Direction.IN, ifindex: int = 3) -> RawFrame:
    return RawFrame(ts_ns=TS, data=data, wire_len=len(data) if wire_len is None else wire_len, cap_len=len(data),
                    ifindex=ifindex, link_type=link, direction=direction)


def S(data: bytes, **kw) -> PacketSummary:
    s = summarize(frame_of(data, **kw))
    assert not s.flags & F_INTERNAL_ERROR
    assert s == dissect(frame_of(data, **kw)).summary, "第二の実装(dissect)と一致しません"
    return s


def check(s: PacketSummary, **expected: object) -> None:
    for name, value in expected.items():
        assert getattr(s, name) == value, f"{name}: {getattr(s, name)!r} != {value!r}"


# ============ TCP ============


def test_tcp_syn_over_ipv4_every_field() -> None:
    s = S(tcp4_frame(flags=0x02, seq=0xDEADBEEF, ack=0, sport=50000, dport=443))
    check(s, ts_ns=TS, direction=Direction.IN, ifindex=3, wire_len=54, cap_len=54, eth_src=MAC_A, eth_dst=MAC_B,
          vlan=-1, ethertype=0x0800, ip_version=4, src=S4, dst=D4, proto=6, ttl=64, sport=50000, dport=443,
          tcp_flags=0x02, tcp_seq=0xDEADBEEF, tcp_ack=0, tcp_window=64240, payload_off=54, payload_len=0,
          icmp_type=0, icmp_code=0, arp_op=0, frag_offset=0, flags=0)
    assert s.src_ip == "10.0.0.1" and s.dst_ip == "10.0.0.2" and s.has_ports and not s.is_anomalous


def test_tcp_payload_length_comes_from_ip_header_and_skips_options() -> None:
    options = bytes([2, 4, 5, 0xB4, 4, 2, 8, 10]) + be(111, 4) + be(0, 4) + bytes([1, 3, 3, 7]) + bytes([1, 1, 1, 1]) * 0
    s = S(tcp4_frame(b"x" * 100, flags=0x18, options=options))  # オプション 20 バイト
    check(s, payload_off=14 + 20 + 20 + 20, payload_len=100, tcp_flags=0x18)


def test_ethernet_padding_is_not_counted_as_payload() -> None:
    frame = tcp4_frame(flags=0x10, pad_to=60)  # 54 バイトの ACK を 60 バイトに水増し(最小フレーム長)
    assert len(frame) == 60
    check(S(frame), payload_len=0, wire_len=60)


def test_payload_length_survives_snaplen_truncation() -> None:
    full = tcp4_frame(b"y" * 1400, flags=0x18)
    cut = full[:100]  # snaplen=100 でキャプチャ。ヘッダは全部ある
    s = S(cut, wire_len=len(full))
    check(s, payload_len=1400, cap_len=100, wire_len=len(full), flags=0)  # 切れていても、元の長さが分かる


@pytest.mark.parametrize("flags", range(256))
def test_every_tcp_flag_combination_round_trips(flags: int) -> None:
    assert S(tcp4_frame(flags=flags)).tcp_flags == flags


def test_tcp_ipv6() -> None:
    s = S(tcp6_frame(b"hello", flags=0x18))
    check(s, ip_version=6, ethertype=0x86DD, src=S6, dst=D6, proto=6, ttl=64, sport=50000, dport=443, payload_off=14 + 40 + 20,
          payload_len=5, flags=0)
    assert s.src_ip == "2001:db8::1"


@pytest.mark.parametrize(("doff_words", "malformed"), [(0, True), (4, True), (5, False), (15, True)])
def test_tcp_data_offset_edge_cases(doff_words: int, malformed: bool) -> None:
    segment = tcp(1, 2, doff_words=doff_words, src_ip=S4, dst_ip=D4)  # 実際のヘッダは 20 バイトだけ
    s = S(ethernet(ipv4(6, segment), 0x0800))
    assert bool(s.flags & F_MALFORMED) is malformed
    assert (s.sport, s.dport) == (1, 2)  # 不正でも、読めたポートは残す


def test_tcp_header_cut_short_reports_truncation_without_partial_fields() -> None:
    full = tcp4_frame(flags=0x02)
    for cut in range(34, 54):  # TCP ヘッダ(20 バイト)の途中
        s = S(full[:cut], wire_len=len(full))
        check(s, flags=F_TRUNCATED, sport=0, dport=0, tcp_flags=0, payload_off=0, ip_version=4, proto=6, src=S4)


# ============ UDP / ICMP / その他の L4 ============


def test_udp_basic_and_length_rules() -> None:
    check(S(udp4_frame(b"z" * 30)), sport=53000, dport=53, payload_off=42, payload_len=30, flags=0)
    # UDP 長が 8 未満 / IP ペイロードより大きい → 不正(ポートは読む)
    for bad in (5, 200):
        s = S(ethernet(ipv4(17, udp(1, 2, b"abc", length=bad, src_ip=S4, dst_ip=D4)), 0x0800))
        check(s, sport=1, dport=2, payload_len=3)
        assert s.flags & F_MALFORMED


def test_icmp_echo_and_icmpv6() -> None:
    s = S(ethernet(ipv4(1, icmp(8, 0, rest=be(0x1111, 2) + be(7, 2), payload=b"ping")), 0x0800))
    check(s, proto=1, icmp_type=8, icmp_code=0, sport=0, dport=0, payload_off=42, payload_len=4)
    s = S(ethernet(ipv6(58, icmp(135, 0, v6=True, src_ip=S6, dst_ip=D6)), 0x86DD))
    check(s, proto=58, icmp_type=135, ip_version=6, payload_len=0)


def test_sctp_ports_and_other_protocols_pass_payload_through() -> None:
    sctp = be(5060, 2) + be(5061, 2) + be(0x11223344, 4) + be(0, 4) + b"chunk"
    check(S(ethernet(ipv4(132, sctp), 0x0800)), proto=132, sport=5060, dport=5061, payload_off=14 + 20 + 12, payload_len=5)
    gre = be(0, 2) + be(0x0800, 2) + b"inner-packet"
    s = S(ethernet(ipv4(47, gre), 0x0800))
    check(s, proto=47, sport=0, dport=0, payload_off=34, payload_len=len(gre))
    assert not s.has_ports


# ============ VLAN ============


def test_single_vlan_tag() -> None:
    s = S(tcp4_frame(vlans=((0x8100, 5, 100),)))
    check(s, vlan=100, ethertype=0x0800, ip_version=4, sport=50000, payload_off=14 + 4 + 20 + 20)


def test_qinq_reports_outermost_vlan_id() -> None:
    s = S(tcp4_frame(vlans=((0x88A8, 0, 200), (0x8100, 3, 100))))
    check(s, vlan=200, ip_version=4, sport=50000, flags=0)


def test_vlan_priority_tag_with_vid_zero() -> None:
    assert S(tcp4_frame(vlans=((0x8100, 7, 0),))).vlan == 0  # VID 0 は「タグなし」(-1)とは別


def test_too_many_vlan_tags_is_malformed() -> None:
    s = S(tcp4_frame(vlans=((0x8100, 0, i) for i in range(1, 6))) if False else tcp4_frame(vlans=tuple((0x8100, 0, i) for i in range(1, 6))))
    check(s, flags=F_MALFORMED | F_UNKNOWN_L3, ip_version=0)


def test_vlan_tag_cut_in_the_middle() -> None:
    check(S(tcp4_frame(vlans=((0x8100, 0, 1),))[:16]), flags=F_TRUNCATED, eth_src=MAC_A, vlan=-1)


# ============ IPv4 のヘッダの細部 ============


def test_ip_options_shift_the_l4_header() -> None:
    frame = ethernet(ipv4(6, tcp(50000, 8080, src_ip=S4, dst_ip=D4), options=b"\x01\x01\x01\x00"), 0x0800)
    check(S(frame), sport=50000, dport=8080, payload_off=14 + 24 + 20)


def test_ipv4_header_length_and_total_length_validation() -> None:
    seg = tcp(1, 2, src_ip=S4, dst_ip=D4)
    # IHL が 5 未満: ヘッダ長として成り立たない。IP の欄は読めるが、L4 には進まない
    check(S(ethernet(ipv4(6, seg, ihl_words=4), 0x0800)), flags=F_MALFORMED, ip_version=4, src=S4, dst=D4, proto=6,
          sport=0, payload_off=0)
    # 全長がヘッダ長(20)より小さい
    s = S(ethernet(ipv4(6, seg, total_len=15), 0x0800))
    check(s, flags=F_MALFORMED, ip_version=4, sport=0, payload_off=0)
    # 全長がヘッダ長以上でも、TCP ヘッダ(20 バイト)が入らないほど短ければ、TCP の長さと矛盾する
    s = S(ethernet(ipv4(6, seg, total_len=30), 0x0800))
    check(s, flags=F_MALFORMED, sport=1, payload_len=0)


def test_ipv4_total_length_zero_is_taken_from_the_frame() -> None:
    frame = ethernet(ipv4(6, tcp(1, 2, payload=b"abc", src_ip=S4, dst_ip=D4), total_len=0), 0x0800)
    check(S(frame), flags=F_LEN_FROM_WIRE, payload_len=3, sport=1)


def test_ipv4_total_length_larger_than_the_frame_is_malformed() -> None:
    frame = ethernet(ipv4(6, tcp(1, 2, src_ip=S4, dst_ip=D4), total_len=1500), 0x0800)
    assert S(frame).flags & F_MALFORMED


def test_ipv4_version_mismatch_is_malformed() -> None:
    check(S(ethernet(ipv4(6, tcp(1, 2), version=5), 0x0800)), flags=F_MALFORMED, ip_version=0, ethertype=0x0800)


def test_ipv4_options_cut_in_the_middle() -> None:
    frame = ethernet(ipv4(6, tcp(1, 2), options=b"\x01" * 20), 0x0800)  # IHL=10(40 バイト)
    s = S(frame[:14 + 30], wire_len=len(frame))
    check(s, flags=F_TRUNCATED, ip_version=4, src=S4, dst=D4, proto=6, payload_off=0)


# ============ フラグメント ============


@pytest.mark.parametrize(("kw", "flags", "frag_offset", "ports"), [
    ({}, 0, 0, True),
    ({"df": True}, 0, 0, True),  # DF だけでは分割ではない
    ({"mf": True}, F_FRAGMENT, 0, True),  # 先頭: L4 ヘッダがある
    ({"mf": True, "frag_bytes": 1480}, F_FRAGMENT | F_LATER_FRAGMENT, 1480, False),  # 中間
    ({"frag_bytes": 2960}, F_FRAGMENT | F_LATER_FRAGMENT, 2960, False),  # 最後(MF なしでもオフセットあり)
])
def test_ipv4_fragments(kw: dict, flags: int, frag_offset: int, ports: bool) -> None:
    # 非先頭フラグメントの中身が「UDP ヘッダに見えるバイト列」でも、ポートとして読んではならない
    s = S(ethernet(ipv4(17, udp(53000, 53, b"data", src_ip=S4, dst_ip=D4), **kw), 0x0800))
    check(s, flags=flags, frag_offset=frag_offset)
    assert s.has_ports is ports
    if not ports:
        check(s, sport=0, dport=0, payload_off=34, payload_len=12)  # フラグメントのデータ全体


# ============ IPv6 ============


def test_ipv6_extension_header_chain_is_followed_to_l4() -> None:
    seg = tcp(50000, 443, payload=b"abc", src_ip=S6, dst_ip=D6)
    chain = v6_ext(0, 60) + v6_ext(60, 43, length_units=1) + v6_ext(43, 6)  # HBH → DestOpts → Routing → TCP
    s = S(ethernet(ipv6(0, chain + seg), 0x86DD))
    check(s, proto=6, sport=50000, dport=443, payload_len=3, payload_off=14 + 40 + len(chain) + 20, flags=0)


def test_ipv6_ah_header_length_unit() -> None:
    seg = tcp(1, 2, src_ip=S6, dst_ip=D6)
    ah = v6_ah(6, length_field=4)  # 全体 24 バイト
    s = S(ethernet(ipv6(51, ah + seg), 0x86DD))
    check(s, proto=6, sport=1, payload_off=14 + 40 + 24 + 20)


@pytest.mark.parametrize(("offset", "more", "flags", "ports"), [
    (0, False, 0, True),  # atomic fragment: 分割されていない(RFC 6946)
    (0, True, F_FRAGMENT, True),
    (1232, True, F_FRAGMENT | F_LATER_FRAGMENT, False),
    (2464, False, F_FRAGMENT | F_LATER_FRAGMENT, False),
])
def test_ipv6_fragment_header(offset: int, more: bool, flags: int, ports: bool) -> None:
    seg = udp(5000, 53, b"dns", src_ip=S6, dst_ip=D6)
    s = S(ethernet(ipv6(44, v6_fragment(17, offset, more) + seg), 0x86DD))
    check(s, proto=17, flags=flags, frag_offset=offset)
    assert s.has_ports is ports


def test_ipv6_too_many_extension_headers_is_malformed() -> None:
    nine = b"".join(v6_ext(60, 60) for _ in range(8)) + v6_ext(60, 6)  # ちょうど 9 個: 上限(8)を 1 つ超える
    s = S(ethernet(ipv6(60, nine + tcp(1, 2)), 0x86DD))
    check(s, flags=F_MALFORMED, ip_version=6, sport=0)
    ten = b"".join(v6_ext(60, 60) for _ in range(9)) + v6_ext(60, 6)
    check(S(ethernet(ipv6(60, ten + tcp(1, 2)), 0x86DD)), flags=F_MALFORMED, ip_version=6, sport=0)
    ok = b"".join(v6_ext(60, 60) for _ in range(7)) + v6_ext(60, 6)  # ちょうど 8 個までは許す
    assert S(ethernet(ipv6(60, ok + tcp(1, 2)), 0x86DD)).sport == 1


def test_ipv6_extension_header_cut_in_the_middle() -> None:
    frame = ethernet(ipv6(0, v6_ext(0, 60, length_units=3) + b"x" * 40), 0x86DD)
    s = S(frame[:14 + 40 + 12], wire_len=len(frame))
    check(s, flags=F_TRUNCATED, proto=0, payload_off=0, ip_version=6)


def test_ipv6_jumbo_hop_by_hop_uses_frame_length() -> None:
    seg = tcp(1, 2, payload=b"q" * 10, src_ip=S6, dst_ip=D6)
    s = S(ethernet(ipv6(0, v6_ext(0, 6) + seg, plen=0), 0x86DD))
    check(s, flags=F_LEN_FROM_WIRE, payload_len=10, sport=1)


def test_ipv6_payload_length_larger_than_the_frame_is_malformed() -> None:
    assert S(ethernet(ipv6(6, tcp(1, 2, src_ip=S6, dst_ip=D6), plen=900), 0x86DD)).flags & F_MALFORMED


def test_ipv6_esp_and_no_next_header_have_no_l4_ports() -> None:
    check(S(ethernet(ipv6(50, b"\x00" * 40), 0x86DD)), proto=50, sport=0, payload_len=40)
    check(S(ethernet(ipv6(59, b""), 0x86DD)), proto=59, payload_len=0, flags=0)


# ============ ARP ・その他のフレーム ============


def test_arp_request_and_reply() -> None:
    req = S(ethernet(arp(1, "10.0.0.1", "10.0.0.2"), 0x0806, dst=b"\xff" * 6))
    check(req, ethertype=0x0806, arp_op=1, src=S4, dst=D4, ip_version=0, flags=0, eth_dst=b"\xff" * 6)
    check(S(ethernet(arp(2, "10.0.0.2", "10.0.0.1"), 0x0806)), arp_op=2, src=D4, dst=S4)


def test_arp_not_ipv4_over_ethernet_is_malformed_and_short_arp_truncated() -> None:
    s = S(ethernet(arp(1, "10.0.0.1", "10.0.0.2", ptype=0x86DD), 0x0806))
    check(s, flags=F_MALFORMED, arp_op=1, src=b"", dst=b"")
    check(S(ethernet(arp(1, "10.0.0.1", "10.0.0.2"), 0x0806)[:14 + 20]), flags=F_TRUNCATED, arp_op=0)


def test_unknown_ethertypes_and_llc() -> None:
    check(S(ethernet(b"\x02\x07" + bytes(40), 0x88CC)), flags=F_UNKNOWN_L3, ethertype=0x88CC, ip_version=0)
    check(S(ethernet(b"\x42\x42\x03" + bytes(40), 0x0026)), flags=F_UNKNOWN_L3, ethertype=0)  # 802.3 長さ形式(STP など)


def test_frames_shorter_than_an_ethernet_header() -> None:
    for n in range(0, 14):
        check(S(b"\xaa" * n), flags=F_TRUNCATED, eth_src=b"", ip_version=0, wire_len=n)


# ============ RAW_IP ============


def test_raw_ip_link_type() -> None:
    v4 = S(ipv4(6, tcp(50000, 443, src_ip=S4, dst_ip=D4)), link=LinkType.RAW_IP)
    check(v4, ethertype=0x0800, ip_version=4, eth_src=b"", sport=50000, payload_off=40)
    v6 = S(ipv6(17, udp(1, 2, b"x", src_ip=S6, dst_ip=D6)), link=LinkType.RAW_IP)
    check(v6, ethertype=0x86DD, ip_version=6, dport=2, payload_off=48, payload_len=1)
    check(S(b"\x20" + bytes(40), link=LinkType.RAW_IP), flags=F_MALFORMED | F_UNKNOWN_L3)
    check(S(b"", link=LinkType.RAW_IP), flags=F_TRUNCATED)


# ============ メタ情報・安全性 ============


def test_direction_ifindex_and_timestamp_pass_through() -> None:
    s = S(tcp4_frame(), direction=Direction.OUT, ifindex=9)
    check(s, direction=Direction.OUT, ifindex=9, ts_ns=TS)


def test_summary_is_an_immutable_tuple_usable_as_a_dict_key() -> None:
    s = S(tcp4_frame())
    assert hash(s) == hash(summarize(frame_of(tcp4_frame())))
    with pytest.raises(AttributeError):
        s.sport = 1  # type: ignore[misc]


def test_internal_errors_are_contained_and_flagged(monkeypatch) -> None:
    import netsentinel.analysis.summarizer as module

    def boom(*_a, **_k):
        raise RuntimeError("bug")

    monkeypatch.setattr(module, "_ipv4", boom)
    s = summarize(frame_of(tcp4_frame()))
    assert s.flags == F_MALFORMED | F_INTERNAL_ERROR and s.wire_len == 54 and s.ts_ns == TS
