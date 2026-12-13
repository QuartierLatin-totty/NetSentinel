"""dissect(層ごとの詳細)・チェックサム・TCP オプション・hexdump のテスト。"""

from __future__ import annotations

import pytest
from analysis_builders import (
    D4, D6, S4, S6, be, ethernet, icmp, ipv4, ipv6, tcp, tcp4_frame, tcp6_frame, udp, udp4_frame, v6_ext, v6_fragment,
)

from netsentinel.analysis import dissect, hexdump
from netsentinel.analysis.describe import describe_packet, format_summary, tcp_flags_compact, tcp_flags_names
from netsentinel.analysis.dissect import internet_checksum_ok
from netsentinel.analysis.layers import (
    EthernetLayer, IcmpLayer, Ipv4Layer, Ipv6ExtLayer, Ipv6Layer, TcpLayer, UdpLayer, VlanLayer,
)
from netsentinel.core.models import Direction, RawFrame
from netsentinel.core.models.packet import F_TRUNCATED


def frame(data: bytes, wire_len: int | None = None) -> RawFrame:
    return RawFrame(ts_ns=1_700_000_000_000_000_000, data=data, wire_len=len(data) if wire_len is None else wire_len,
                    cap_len=len(data), ifindex=2, direction=Direction.OUT)


OPTIONS = (bytes([2, 4, 5, 0xB4])  # MSS 1460
           + bytes([4, 2])  # SACK permitted
           + bytes([8, 10]) + be(111, 4) + be(222, 4)  # Timestamps
           + bytes([1])  # NOP
           + bytes([3, 3, 7]))  # Window Scale 7  → 4+2+10+1+3 = 20 バイト


# ============ 層の構造 ============


def test_ethernet_ipv4_tcp_layers_with_offsets_and_fields() -> None:
    p = dissect(frame(tcp4_frame(b"hello", flags=0x18, seq=7, ack=9, options=OPTIONS)))
    kinds = [type(layer) for layer in p.layers]
    assert kinds == [EthernetLayer, Ipv4Layer, TcpLayer]
    eth, ip, tcp_layer = p.layers
    assert (eth.offset, eth.length, eth.ethertype) == (0, 14, 0x0800)
    assert (ip.offset, ip.length, ip.ihl, ip.ttl, ip.protocol, ip.total_length) == (14, 20, 20, 64, 6, 20 + 40 + 5)
    assert (ip.identification, ip.src, ip.dst, ip.dont_fragment, ip.more_fragments) == (0x1234, S4, D4, False, False)
    assert (tcp_layer.offset, tcp_layer.length, tcp_layer.data_offset) == (34, 40, 40)
    assert (tcp_layer.sport, tcp_layer.dport, tcp_layer.seq, tcp_layer.ack, tcp_layer.flags) == (50000, 443, 7, 9, 0x18)
    assert p.payload is not None and (p.payload.offset, p.payload.data, p.payload.truncated) == (74, b"hello", False)
    assert p.ranges() == [("Ethernet", 0, 14), ("IPv4", 14, 20), ("TCP", 34, 40), ("ペイロード", 74, 5)]
    assert p.layer(TcpLayer) is tcp_layer and p.layer(UdpLayer) is None and p.issues == ()


def test_tcp_options_are_parsed_by_kind() -> None:
    options = dissect(frame(tcp4_frame(options=OPTIONS))).layer(TcpLayer).options
    assert [(o.name, o.value) for o in options] == [
        ("MSS", 1460), ("SACK Permitted", None), ("Timestamps", (111, 222)), ("NOP", None), ("Window Scale", 7)]


def test_tcp_sack_blocks_and_unknown_option_and_eol() -> None:
    raw = bytes([5, 18]) + be(100, 4) + be(200, 4) + be(300, 4) + be(400, 4) + bytes([254, 4, 9, 9]) + bytes([0, 0])
    options = dissect(frame(tcp4_frame(options=raw))).layer(TcpLayer).options
    assert options[0].name == "SACK" and options[0].value == ((100, 200), (300, 400))
    assert options[1].name == "kind 254" and options[1].data == b"\x09\x09"
    assert options[2].name == "EOL"  # EOL の後ろはパディングとして読まない


@pytest.mark.parametrize("bad", [bytes([2, 1, 0, 0]), bytes([2, 9, 0, 0]), bytes([8, 0, 0, 0])])
def test_malformed_tcp_options_stop_parsing_with_an_issue(bad: bytes) -> None:
    p = dissect(frame(tcp4_frame(options=bad)))
    assert any("オプション" in i for i in p.issues)
    assert p.summary.sport == 50000  # 固定ヘッダの解析は影響を受けない


def test_vlan_layers_and_qinq() -> None:
    p = dissect(frame(tcp4_frame(vlans=((0x88A8, 5, 200), (0x8100, 3, 100)))))
    vlans = [layer for layer in p.layers if isinstance(layer, VlanLayer)]
    assert [(v.tpid, v.pcp, v.vid, v.ethertype, v.offset) for v in vlans] == [(0x88A8, 5, 200, 0x8100, 14),
                                                                              (0x8100, 3, 100, 0x0800, 18)]
    assert p.layer(EthernetLayer).ethertype == 0x88A8 and p.summary.vlan == 200


def test_ipv4_flag_bits_dscp_and_options() -> None:
    frame_bytes = ethernet(ipv4(6, tcp(1, 2, src_ip=S4, dst_ip=D4), df=True, dscp=46, options=b"\x01\x01\x01\x00"), 0x0800)
    ip = dissect(frame(frame_bytes)).layer(Ipv4Layer)
    assert (ip.dont_fragment, ip.dscp, ip.ecn, ip.ihl, ip.options, ip.length) == (True, 46, 0, 24, b"\x01\x01\x01\x00", 24)


def test_ipv6_header_fields_and_extension_layers() -> None:
    seg = tcp(1, 2, src_ip=S6, dst_ip=D6)
    packet = ethernet(ipv6(0, v6_ext(0, 44) + v6_fragment(6, 0, True, ident=0x01020304) + seg, tc=0xB8, flow=0x12345, hlim=33),
                      0x86DD)
    p = dissect(frame(packet))
    ip, hbh, frag = p.layer(Ipv6Layer), p.layers[2], p.layers[3]
    assert (ip.traffic_class, ip.flow_label, ip.hop_limit, ip.next_header) == (0xB8, 0x12345, 33, 0)
    assert isinstance(hbh, Ipv6ExtLayer) and (hbh.header_type, hbh.next_header, hbh.name) == (0, 44, "IPv6 Hop-by-Hop")
    assert (frag.header_type, frag.fragment_offset, frag.more_fragments, frag.identification) == (44, 0, True, 0x01020304)


def test_icmp_and_udp_layers() -> None:
    p = dissect(frame(ethernet(ipv4(1, icmp(8, 0, rest=be(0x1234, 2) + be(9, 2), payload=b"p")), 0x0800)))
    layer = p.layer(IcmpLayer)
    assert (layer.version, layer.type, layer.code, layer.rest, layer.name) == (4, 8, 0, be(0x1234, 2) + be(9, 2), "ICMP")
    p = dissect(frame(udp4_frame(b"abcdef", 5000, 5001)))
    udp_layer = p.layer(UdpLayer)
    assert (udp_layer.sport, udp_layer.dport, udp_layer.udp_length) == (5000, 5001, 14)


def test_payload_is_limited_to_what_was_captured_and_flags_truncation() -> None:
    full = tcp4_frame(b"p" * 500)
    p = dissect(frame(full[:100], wire_len=len(full)))
    assert p.payload.declared_length == 500 and len(p.payload.data) == 100 - 54 and p.payload.truncated


def test_payload_excludes_ethernet_padding() -> None:
    p = dissect(frame(tcp4_frame(flags=0x10, pad_to=60)))
    assert p.payload.data == b"" and p.payload.declared_length == 0


# ============ チェックサム ============


def test_good_checksums_verify_for_every_protocol() -> None:
    v4 = dissect(frame(tcp4_frame(b"data")))
    assert v4.layer(Ipv4Layer).checksum_ok is True and v4.layer(TcpLayer).checksum_ok is True
    assert dissect(frame(udp4_frame(b"data"))).layer(UdpLayer).checksum_ok is True
    assert dissect(frame(tcp6_frame(b"data"))).layer(TcpLayer).checksum_ok is True
    p = dissect(frame(ethernet(ipv4(1, icmp(8, 0, payload=b"ping")), 0x0800)))
    assert p.layer(IcmpLayer).checksum_ok is True  # ICMPv4: 疑似ヘッダなし
    p = dissect(frame(ethernet(ipv6(58, icmp(128, 0, v6=True, src_ip=S6, dst_ip=D6, payload=b"ping")), 0x86DD)))
    assert p.layer(IcmpLayer).checksum_ok is True  # ICMPv6: 疑似ヘッダあり
    assert dissect(frame(ethernet(ipv6(17, udp(1, 2, b"x", src_ip=S6, dst_ip=D6)), 0x86DD))).layer(UdpLayer).checksum_ok


def test_corrupted_bytes_break_the_checksums() -> None:
    data = bytearray(tcp4_frame(b"data"))
    data[-1] ^= 0xFF  # ペイロードを 1 バイト破損
    assert dissect(frame(bytes(data))).layer(TcpLayer).checksum_ok is False
    data = bytearray(tcp4_frame(b"data"))
    data[22] ^= 0x01  # IPv4 の TTL を破損 → ヘッダチェックサム不一致
    p = dissect(frame(bytes(data)))
    assert p.layer(Ipv4Layer).checksum_ok is False
    assert p.layer(TcpLayer).checksum_ok is True  # TTL は TCP の疑似ヘッダに入らないので、TCP 側は正しいまま
    data = bytearray(tcp4_frame(b"data"))
    data[26] ^= 0x01  # 送信元アドレスを破損 → IPv4 も疑似ヘッダ経由の TCP も不一致
    p = dissect(frame(bytes(data)))
    assert p.layer(Ipv4Layer).checksum_ok is False and p.layer(TcpLayer).checksum_ok is False


def test_checksum_is_unverifiable_when_incomplete_or_fragmented_or_unused() -> None:
    full = tcp4_frame(b"data" * 20)
    assert dissect(frame(full[:70], wire_len=len(full))).layer(TcpLayer).checksum_ok is None  # 切れている
    frag = ethernet(ipv4(17, udp(1, 2, b"abcd", src_ip=S4, dst_ip=D4), mf=True), 0x0800)
    assert dissect(frame(frag)).layer(UdpLayer).checksum_ok is None  # フラグメント
    no_checksum = ethernet(ipv4(17, udp(1, 2, b"abcd", good_checksum=False)), 0x0800)
    assert dissect(frame(no_checksum)).layer(UdpLayer).checksum_ok is None  # IPv4 の UDP チェックサム 0 = 使わない


def test_checksum_primitive_against_known_vectors() -> None:
    # RFC 1071 の例: 00 01 f2 03 f4 f5 f6 f7 の和の補数は 0x220d  → 補数を付けて検証すると OK
    assert internet_checksum_ok(bytes.fromhex("0001f203f4f5f6f7220d"))
    assert not internet_checksum_ok(bytes.fromhex("0001f203f4f5f6f7220e"))
    assert internet_checksum_ok(bytes.fromhex("0001f203f4f5f6f7") + b"\x22\x0d")
    assert internet_checksum_ok(bytes([0xFF, 0xFF]))
    assert internet_checksum_ok(bytes.fromhex("ffff00"))  # 奇数長は末尾に 0 を足して数える
    assert not internet_checksum_ok(bytes.fromhex("01fe")) and not internet_checksum_ok(b"\xff")
    assert not internet_checksum_ok(b"")
    assert internet_checksum_ok(bytes.fromhex("00ff"), initial=0xFF00)  # 疑似ヘッダ分を初期値で足せる


# ============ 表示 ============


def test_hexdump_layout() -> None:
    data = bytes(range(0x30, 0x30 + 20)) + b"\x00\xff"
    lines = hexdump(data).split("\n")
    assert lines[0] == "0000  30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f  |0123456789:;<=>?|"
    assert lines[1] == "0010  40 41 42 43 00 ff" + " " * 30 + "  |@ABC..|"
    assert hexdump(b"") == "" and hexdump(b"ab", width=1).split("\n") == ["0000  61  |a|", "0001  62  |b|"]
    assert hexdump(b"a", start=0x100).startswith("0100  ")
    with pytest.raises(ValueError):
        hexdump(b"a", width=0)


def test_flag_text_formats() -> None:
    assert tcp_flags_names(0x12) == "SYN|ACK" and tcp_flags_names(0) == "-"
    assert tcp_flags_compact(0x12) == "S." and tcp_flags_compact(0x10) == "." and tcp_flags_compact(0x18) == "P."
    assert tcp_flags_compact(0x11) == "F." and tcp_flags_compact(0) == "none"


def test_summary_line_formats() -> None:
    p = dissect(frame(tcp4_frame(b"abc", flags=0x18, seq=5, ack=6)))
    line = format_summary(p.summary)
    assert line == "22:13:20.000000 OUT 10.0.0.1:50000 > 10.0.0.2:443 TCP [P.] seq 5 ack 6 win 64240 len 3"
    v6 = format_summary(dissect(frame(tcp6_frame(b"", flags=0x02))).summary)
    assert "[2001:db8::1]:50000 > [2001:db8::2]:443 TCP [S]" in v6
    cut = format_summary(dissect(frame(tcp4_frame(b"x" * 50)[:40], wire_len=104)).summary)
    assert cut.endswith("{truncated}")


def test_describe_packet_value_formats() -> None:
    seg = tcp(50000, 443, src_ip=S4, dst_ip=D4)
    text = "\n".join(describe_packet(dissect(frame(ethernet(ipv4(6, seg, df=True), 0x0800)))))
    assert "dont_fragment: はい" in text and "more_fragments: いいえ" in text
    assert "src: 10.0.0.1" in text and "ethertype: 0x0800" in text
    ck = int.from_bytes(seg[16:18], "big")
    assert f"checksum: 0x{ck:04x}" in text and len(f"{ck:04x}") == 4
    from netsentinel.analysis.describe import _value_text
    assert _value_text("checksum", 0xAB) == "0x00ab" and _value_text("ethertype", 0x86DD) == "0x86dd"  # 0 埋め 4 桁


def test_describe_packet_mentions_issues_and_checksum_caveat() -> None:
    lines = describe_packet(dissect(frame(tcp4_frame(b"data")[:56], wire_len=58)))
    text = "\n".join(lines)
    assert "Ethernet" in text and "TCP" in text
    assert "申告 4 バイト、見えている 2 バイト" in text
    data = bytearray(tcp4_frame(b"data"))
    data[-1] ^= 1
    assert "NIC オフロード" in "\n".join(describe_packet(dissect(frame(bytes(data)))))
    trunc = dissect(frame(tcp4_frame(b"d" * 40)[:40], wire_len=94))
    assert trunc.flags & F_TRUNCATED and any("TCP ヘッダが途中で切れています" in i for i in trunc.issues)
