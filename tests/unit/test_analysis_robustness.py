"""壊れた入力・切れた入力に対する解析の堅牢性。

  1. 全長の切り詰め総当たり: どのパケットも、1 バイトずつ切ったすべての長さで、例外なく・矛盾なく解析できる。
  2. 部分的な情報は「正しい部分集合」: 切れたパケットで読めたフィールドは、切れていない時の値と必ず一致する。
  3. ランダムな破損(ファジング): 何万通りに壊しても、summarize は例外を出さず(F_INTERNAL_ERROR が立たない)、
     第二の実装 dissect と、全フィールドで一致する。
"""

from __future__ import annotations

import random

import pytest
from analysis_builders import (
    S4, S6, arp, D4, D6, ethernet, icmp, ipv4, ipv6, tcp, tcp4_frame, tcp6_frame, udp, udp4_frame, v6_ah, v6_ext,
    v6_fragment, be,
)

from netsentinel.analysis import dissect, summarize
from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.core.models.packet import F_INTERNAL_ERROR, F_MALFORMED, F_TRUNCATED

V6_EXT_TYPES = {0, 43, 44, 51, 60, 135, 139, 140}


def corpus() -> list[tuple[str, bytes, LinkType]]:
    opts = bytes([2, 4, 5, 0xB4, 4, 2, 8, 10]) + be(1, 4) + be(2, 4) + bytes([1, 3, 3, 7])
    seg6 = tcp(50000, 443, payload=b"abc", src_ip=S6, dst_ip=D6)
    frames = {
        "tcp4": tcp4_frame(b"x" * 40, flags=0x18),
        "tcp4_opts": tcp4_frame(b"x" * 10, flags=0x12, options=opts),
        "tcp4_vlan": tcp4_frame(b"hi", vlans=((0x8100, 1, 5),)),
        "tcp4_qinq": tcp4_frame(b"hi", vlans=((0x88A8, 0, 200), (0x8100, 3, 100))),
        "udp4": udp4_frame(b"d" * 30),
        "icmp4": ethernet(ipv4(1, icmp(8, 0, payload=b"ping")), 0x0800),
        "frag_first": ethernet(ipv4(17, udp(1, 2, b"abcd", src_ip=S4, dst_ip=D4), mf=True), 0x0800),
        "frag_later": ethernet(ipv4(17, b"later-data!!", mf=True, frag_bytes=1480), 0x0800),
        "ip_options": ethernet(ipv4(6, tcp(1, 2, src_ip=S4, dst_ip=D4), options=b"\x01\x01\x01\x00"), 0x0800),
        "tcp6": tcp6_frame(b"hello"),
        "v6_chain": ethernet(ipv6(0, v6_ext(0, 60) + v6_ext(60, 43, length_units=1) + v6_ext(43, 6) + seg6), 0x86DD),
        "v6_ah": ethernet(ipv6(51, v6_ah(6) + seg6), 0x86DD),
        "v6_frag_first": ethernet(ipv6(44, v6_fragment(17, 0, True) + udp(1, 2, b"x", src_ip=S6, dst_ip=D6)), 0x86DD),
        "v6_frag_later": ethernet(ipv6(44, v6_fragment(17, 1232, True) + b"fragment-bytes!!"), 0x86DD),
        "v6_jumbo": ethernet(ipv6(0, v6_ext(0, 6) + seg6, plen=0), 0x86DD),
        "icmp6": ethernet(ipv6(58, icmp(135, 0, v6=True, src_ip=S6, dst_ip=D6, payload=b"x" * 16)), 0x86DD),
        "sctp": ethernet(ipv4(132, be(1, 2) + be(2, 2) + be(0, 4) + be(0, 4) + b"c"), 0x0800),
        "gre": ethernet(ipv4(47, b"\0\0\x08\0inner"), 0x0800),
        "arp": ethernet(arp(1, "10.0.0.1", "10.0.0.2"), 0x0806),
        "lldp": ethernet(b"\x02\x07" + bytes(40), 0x88CC),
        "llc": ethernet(b"\x42\x42\x03" + bytes(40), 0x0026),
    }
    out = [(name, data, LinkType.ETHERNET) for name, data in frames.items()]
    out.append(("raw4", ipv4(6, tcp(1, 2, src_ip=S4, dst_ip=D4)), LinkType.RAW_IP))
    out.append(("raw6", ipv6(17, udp(1, 2, b"abc", src_ip=S6, dst_ip=D6)), LinkType.RAW_IP))
    return out


def frame(data: bytes, link: LinkType, *, wire_len: int | None = None) -> RawFrame:
    return RawFrame(ts_ns=1, data=data, wire_len=len(data) if wire_len is None else wire_len, cap_len=len(data),
                    ifindex=1, link_type=link, direction=Direction.OUT)


CORPUS = corpus()


@pytest.mark.parametrize(("name", "data", "link"), CORPUS, ids=[c[0] for c in CORPUS])
def test_every_truncation_length_is_handled_consistently(name: str, data: bytes, link: LinkType) -> None:
    full = summarize(frame(data, link))
    assert full.flags & F_INTERNAL_ERROR == 0
    stable = ("ethertype", "ip_version", "src", "dst", "proto", "ttl", "eth_src", "eth_dst", "vlan", "arp_op")
    for cut in range(len(data) + 1):
        f = frame(data[:cut], link, wire_len=len(data))  # snaplen で cut バイトに切られたキャプチャ
        s = summarize(f)
        assert not s.flags & F_INTERNAL_ERROR, f"cut={cut}"
        assert s == dissect(f).summary, f"cut={cut}: summarize と dissect が食い違います"
        assert s.cap_len == cut and s.wire_len == len(data)
        for field in stable:  # 読めたフィールドは、切れていない時と同じ値(違う値を「でっち上げ」ない)
            value, truth = getattr(s, field), getattr(full, field)
            if field == "proto" and s.flags & (F_TRUNCATED | F_MALFORMED) and value in V6_EXT_TYPES:
                continue  # IPv6 の拡張ヘッダの途中で止まったとき、proto は「たどり着けた最後のヘッダの種別」(仕様)
            assert value in (truth, type(truth)(0) if isinstance(truth, int) else truth, b"", -1), \
                f"cut={cut} {field}: {value!r} (正: {truth!r})"
        if s.payload_off:
            assert s.payload_len == full.payload_len or full.flags & F_INTERNAL_ERROR, f"cut={cut}"
        if s.sport or s.dport:
            assert (s.sport, s.dport) == (full.sport, full.dport), f"cut={cut}"
        if s.tcp_flags or s.tcp_seq:
            assert (s.tcp_flags, s.tcp_seq, s.tcp_ack, s.tcp_window) == (full.tcp_flags, full.tcp_seq, full.tcp_ack,
                                                                       full.tcp_window), f"cut={cut}"


def mutate(rng: random.Random, original: bytes) -> bytes:
    raw = bytearray(original)
    for _ in range(rng.randint(1, 4)):
        if not raw:
            break
        pos = rng.randrange(len(raw))
        kind = rng.random()
        if kind < 0.55:
            raw[pos] = rng.choice([0, 1, 0x0F, 0x40, 0x45, 0x60, 0x7F, 0x80, 0xFF, rng.randrange(256)])
        elif kind < 0.7:
            del raw[pos:pos + rng.randint(1, 10)]
        elif kind < 0.85:
            raw[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        else:
            raw[pos:] = raw[pos:][: rng.randint(0, 6)]  # 末尾を切る
    return bytes(raw)


def test_fuzzing_never_crashes_and_both_implementations_agree() -> None:
    rng = random.Random(20261118)
    checked = 0
    for name, original, link in CORPUS:
        for _ in range(1200):
            data = mutate(rng, original)
            wire = max(len(data), len(original)) if rng.random() < 0.3 else len(data)
            f = frame(data, link, wire_len=wire)
            s = summarize(f)
            assert not s.flags & F_INTERNAL_ERROR, f"{name}: {data.hex()}"
            d = dissect(f)
            assert s == d.summary, f"{name}: {data.hex()}\n  summarize: {s}\n  dissect:   {d.summary}"
            assert s.payload_len >= 0 and s.payload_off >= 0 and s.frag_offset >= 0
            assert len(s.src) in (0, 4, 16) and len(s.dst) in (0, 4, 16)
            checked += 1
    assert checked == 1200 * len(CORPUS)


def test_pure_random_bytes_never_crash() -> None:
    rng = random.Random(7)
    for _ in range(4000):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 120)))
        link = rng.choice(list(LinkType))
        f = frame(data, link)
        s = summarize(f)
        assert not s.flags & F_INTERNAL_ERROR
        assert s == dissect(f).summary
