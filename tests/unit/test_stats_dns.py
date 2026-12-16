"""DnsStats: 実際のフレームを summarize → DnsStats に通して数える。DNS メッセージはテスト側のビルダー(dns_builders)で独立に作る。"""

from __future__ import annotations

import random
from collections import Counter

import dns_builders as dnsb
from analysis_builders import tcp4_frame, udp4_frame
from netsentinel.analysis import summarize
from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.stats import DnsStats, StatsConfig

NS = 1_000_000_000


def raw(data: bytes, t: float = 1.0, *, d: Direction = Direction.OUT, ifindex: int = 1, snap: int | None = None, wire: int | None = None) -> RawFrame:
    cap = data[:snap] if snap else data
    return RawFrame(ts_ns=round(t * NS), data=cap, wire_len=wire or len(data), cap_len=len(cap), ifindex=ifindex,
                    link_type=LinkType.ETHERNET, direction=d)


def feed(ds: DnsStats, frames: list[RawFrame]) -> None:
    ds.on_packets(frames, [summarize(f) for f in frames])


def query(name: str, t: float = 1.0, **kw) -> RawFrame:
    return raw(udp4_frame(dnsb.simple_query(name), 53000, 53), t, **kw)


def response(name: str, rcode: int, t: float = 1.0, **kw) -> RawFrame:
    msg = dnsb.header(7, qr=1, rcode=rcode, qd=1) + dnsb.question(dnsb.name(name))
    return raw(udp4_frame(msg, 53, 53000), t, d=Direction.IN, **kw)


def test_counts_queries_responses_nxdomain_servfail() -> None:
    ds = DnsStats()
    feed(ds, [query("a.example.com"), query("b.example.com"), response("a.example.com", 0), response("zzz.invalid", 3),
              response("zzz.invalid", 3), response("bad.example.com", 2), response("c.example.com", 5)])
    s = ds.snapshot()
    assert (s.queries, s.responses, s.nxdomain, s.servfail, s.undecodable) == (2, 5, 2, 1, 0)
    assert (s.recent_queries, s.recent_nxdomain) == (2, 2)
    assert {e.key: e.count for e in s.top_nxdomain} == {"zzz.invalid": 2}
    assert {e.key for e in s.top_queries} == {"a.example.com", "b.example.com"}


def test_names_are_lowercased_so_0x20_randomization_does_not_split_counts() -> None:
    ds = DnsStats()
    feed(ds, [query("WwW.ExAmPlE.CoM"), query("wWw.eXaMpLe.cOm"), query("www.example.com")])
    assert [(e.key, e.count) for e in ds.snapshot().top_queries] == [("www.example.com", 3)]


def test_ignores_non_dns_ports_tcp_and_loopback_copies() -> None:
    ds = DnsStats(StatsConfig(loopback_ifindexes=frozenset({9})))
    msg = dnsb.simple_query("a.example.com")
    feed(ds, [raw(udp4_frame(msg, 40000, 5353)),                    # mDNS は既定では対象外
              raw(tcp4_frame(msg, flags=0x18, sport=40000, dport=53)),  # TCP 上の DNS は対象外
              raw(udp4_frame(msg, 40000, 8053)),
              query("lo.example.com", d=Direction.IN, ifindex=9),  # lo の IN 側の複製
              query("lo2.example.com", d=Direction.OUT, ifindex=9)])
    s = ds.snapshot()
    assert s.queries == 1 and [e.key for e in s.top_queries] == ["lo2.example.com"]


def test_custom_ports_include_mdns() -> None:
    ds = DnsStats(ports=(53, 5353))
    feed(ds, [raw(udp4_frame(dnsb.simple_query("printer.local"), 5353, 5353))])
    assert ds.snapshot().queries == 1


def test_undecodable_payloads_are_counted_not_raised() -> None:
    ds = DnsStats()
    feed(ds, [raw(udp4_frame(b"short", 40000, 53)), raw(udp4_frame(b"", 40000, 53)), query("ok.example.com")])
    s = ds.snapshot()
    assert s.undecodable == 2 and s.queries == 1


def test_fragmented_dns_is_counted_as_undecodable() -> None:
    from netsentinel.core.models.packet import F_FRAGMENT, F_LATER_FRAGMENT

    base = summarize(query("a.example.com"))
    first = base._replace(flags=F_FRAGMENT)
    later = base._replace(flags=F_LATER_FRAGMENT | F_FRAGMENT, payload_off=0)
    ds = DnsStats()
    ds.on_packets([query("a.example.com")] * 2, [first, later])
    s = ds.snapshot()
    assert s.undecodable == 1 and s.queries == 0  # 先頭フラグメントだけでは読めない。後続は DNS のポートも読めないので無視


def test_snaplen_truncated_message_still_counts_the_question() -> None:
    f = query("long-name.example.com")
    cut = raw(f.data, snap=14 + 20 + 8 + 12 + 25, wire=len(f.data))  # 質問の名前が読める位置で切る
    ds = DnsStats()
    feed(ds, [cut])
    assert ds.snapshot().queries == 1


def test_response_without_question_section_is_counted_without_a_name() -> None:
    msg = dnsb.header(1, qr=1, rcode=3, qd=0)
    ds = DnsStats()
    feed(ds, [raw(udp4_frame(msg, 53, 53000), d=Direction.IN)])
    s = ds.snapshot()
    assert s.nxdomain == 1 and s.top_nxdomain[0].key == "(質問なし)"


def test_hostile_names_are_escaped_before_reaching_the_snapshot() -> None:
    evil = dnsb.raw_labels(b"\x1b[2J\x1b]0;pwn\x07", b"a.b", b"com")  # 端末の制御列、ラベル内の '.'
    msg = dnsb.header(1, qd=1) + dnsb.question(evil)
    ds = DnsStats()
    feed(ds, [raw(udp4_frame(msg, 40000, 53))])
    key = ds.snapshot().top_queries[0].key
    assert "\x1b" not in key and "\x07" not in key and "\\" in key


def test_random_subdomain_flood_keeps_memory_bounded() -> None:
    cfg = StatsConfig(top_capacity=16)
    ds = DnsStats(cfg)
    rng = random.Random(2)
    for i in range(3000):  # DGA / ランダムサブドメイン攻撃: 名前の種類は無限
        name = f"{rng.getrandbits(48):x}.evil.test"
        feed(ds, [query(name, 1 + i / 3000), response(name, 3, 1 + i / 3000)])
    s = ds.snapshot(top_n=100)
    assert s.queries == 3000 and s.nxdomain == 3000 and s.recent_queries == 3000 and s.recent_nxdomain == 3000  # 合計は正確
    assert len(s.top_queries) <= 2 * 16 * 6 + 1 and all(len(c) <= 2 * 16 + 1 for _, c in ds._queries._ring)  # noqa: SLF001
    assert all(e.error > 0 or e.count == 1 for e in s.top_nxdomain)  # 1 回ずつしか出ない名前の山: 誤差の目印が付く


def test_top_queries_exact_for_a_normal_workload() -> None:
    rng = random.Random(4)
    names = [f"site{i}.example.org" for i in range(30)]
    truth: Counter[str] = Counter()
    ds = DnsStats()
    for i in range(500):
        n = rng.choice(names[:5]) if rng.random() < 0.6 else rng.choice(names)
        truth[n] += 1
        feed(ds, [query(n, 1 + i / 100)])
    top = ds.snapshot(top_n=5).top_queries
    assert {e.key: e.count for e in top} == dict(truth.most_common(5)) and all(e.error == 0 for e in top)


def test_recent_counts_follow_the_window_and_tick() -> None:
    ds = DnsStats(StatsConfig(top_bucket_s=10, top_buckets=3))
    feed(ds, [query("a.example.com", 5)])
    assert ds.snapshot().recent_queries == 1
    ds.tick(100 * NS)
    s = ds.snapshot()
    assert s.recent_queries == 0 and s.queries == 1 and s.top_queries == ()  # 合計は残り、「最近」と上位は時間で消える


def test_udp_header_cut_by_snaplen_is_ignored_even_if_port_zero_is_configured() -> None:
    f = query("a.example.com")
    cut = raw(f.data, snap=14 + 20 + 4, wire=len(f.data))  # UDP ヘッダの途中で切れた(ポートも読めない)
    s = summarize(cut)
    assert s.payload_off == 0
    ds = DnsStats(ports=(0,))  # ポート 0 を対象にしても、「読めなかった」ものを DNS として読んではいけない
    ds.on_packets([cut], [s])
    assert ds.snapshot().queries == 0 and ds.snapshot().undecodable == 0


def test_parse_is_limited_to_1500_bytes(monkeypatch) -> None:
    from netsentinel.analysis import dns_events

    seen: list[int] = []
    real = dns_events.parse_dns
    monkeypatch.setattr(dns_events, "parse_dns", lambda data: (seen.append(len(data)), real(data))[1])
    big = dnsb.simple_query("a.example.com") + b"\x00" * 5000  # 巨大なメッセージでも、読むのは先頭の 1500 バイトまで
    ds = DnsStats()
    feed(ds, [raw(udp4_frame(big, 40000, 53))])
    assert seen == [1500] and ds.snapshot().queries == 1


def test_query_without_question_is_counted_under_a_placeholder_name() -> None:
    ds = DnsStats()
    feed(ds, [raw(udp4_frame(dnsb.header(1, qd=0), 40000, 53))])
    s = ds.snapshot()
    assert s.queries == 1 and s.top_queries[0].key == "(質問なし)"
