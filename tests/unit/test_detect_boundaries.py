"""検知の境界値と内部の記帳の確認。自動の変異テスト(コードを機械的に壊して、テストが落ちるか見る)で「生き残った」壊し方を、
一つずつ、落ちるテストにしたもの。しきい値ちょうど / 1 つ手前、窓・cooldown のちょうどの境界、上限ちょうど、IN と OUT の非対称、など。"""

from __future__ import annotations

import os
import random

import dns_builders as dnsb
import pytest
from detect_builders import ACK, Sink, ctx, dns_nx_pkt, dns_pkt, dns_query_pkt, flow, pkt, probe, syn, synack

from netsentinel.core.errors import ConfigError
from netsentinel.core.models import Alert, Direction, Severity
from netsentinel.core.models.packet import F_FRAGMENT, F_LATER_FRAGMENT
from netsentinel.detect import DetectConfig, DetectionEngine
from netsentinel.detect.badip import BadIpDetector
from netsentinel.detect.base import Detector
from netsentinel.detect.beacon import BeaconDetector, regularity
from netsentinel.detect.config import BadIpConfig, BeaconConfig, DnsAnomalyConfig, PortScanConfig, SynFloodConfig
from netsentinel.detect.dns import DnsAnomalyDetector, odd_reason
from netsentinel.detect.engine import MAX_CONSECUTIVE_ERRORS, DetectStats
from netsentinel.detect.iplist import load_ip_list
from netsentinel.detect.netset import IpSet, parse_set
from netsentinel.detect.portscan import PortScanDetector
from netsentinel.detect.synflood import SynFloodDetector

NS = 1_000_000_000
ATT, VICTIM = "203.0.113.9", "10.0.0.5"


# ================================================================ port_scan
def ps(**over):
    sink = Sink()
    return PortScanDetector(PortScanConfig(**over), sink, ctx()), sink


def test_horizontal_scan_alerts_every_multiple_and_turns_high_at_four_times() -> None:
    d, sink = ps(min_hosts=5, min_ports=1000)
    for i in range(20):
        d.on_flow(probe(ATT, f"10.0.1.{i + 1}", 22, i * 0.1))
    assert [(a.kind, a.details["hosts"], a.severity) for a in sink.alerts] == [
        ("horizontal", 5, Severity.MEDIUM), ("horizontal", 10, Severity.MEDIUM), ("horizontal", 15, Severity.MEDIUM), ("horizontal", 20, Severity.HIGH)]
    a = sink.alerts[0]
    assert a.dst == "" and a.src == ATT and a.details["port"] == 22 and a.details["threshold"] == 5 and a.details["direction"] == "inbound"
    assert len(a.details["sample_hosts"]) == 5 and len(sink.alerts[-1].details["sample_hosts"]) == 5  # 例は 5 台まで


def test_vertical_alert_lists_at_most_ten_sample_ports_and_the_threshold() -> None:
    d, sink = ps(min_ports=30, min_hosts=1000)
    for i in range(30):
        d.on_flow(probe(ATT, VICTIM, 100 + i, i * 0.1))
    a = sink.alerts[0]
    assert a.details["sample_ports"] == list(range(100, 110)) and a.details["threshold"] == 30 and a.details["window_s"] == 60.0


def test_the_vertical_and_horizontal_counters_are_independent() -> None:
    d, sink = ps(min_ports=4, min_hosts=4)
    for i in range(3):
        d.on_flow(probe(ATT, VICTIM, 100 + i, i))  # 縦は 3 個
        d.on_flow(probe(ATT, f"10.0.2.{i + 1}", 9000, i + 0.5))  # 横は 3 台
    assert sink.alerts == []


def invariant(st) -> None:
    from collections import Counter

    by_dst: dict = {}
    by_port: dict = {}
    for _ts, dst, port in st.events:
        by_dst.setdefault(dst, Counter())[port] += 1
        by_port.setdefault(port, Counter())[dst] += 1
    assert {k: dict(v) for k, v in by_dst.items()} == st.by_dst  # 空の入れ物も、数の食い違いも無い
    assert {k: dict(v) for k, v in by_port.items()} == st.by_port


def test_counters_stay_exact_through_expiry_and_repeats() -> None:
    d, _ = ps(min_ports=1000, min_hosts=1000, window_s=30, max_events_per_source=1000)
    rnd = random.Random(5)
    t = 0.0
    for _ in range(4000):
        t += rnd.choice([0.0, 0.1, 1.0, 5.0, 40.0])
        d.on_flow(probe(ATT, f"10.0.0.{rnd.randrange(1, 4)}", rnd.choice([80, 81, 82]), t))
        invariant(d._src[bytes(map(int, ATT.split(".")))])  # noqa: SLF001


def test_a_repeated_port_is_forgotten_only_when_its_last_probe_expires() -> None:
    d, sink = ps(min_ports=3, window_s=60)
    d.on_flow(probe(ATT, VICTIM, 1, 0))
    d.on_flow(probe(ATT, VICTIM, 1, 10))  # 同じポートをもう一度
    d.on_flow(probe(ATT, VICTIM, 2, 65))  # 0 秒のぶんだけ窓の外
    st = d._src[bytes(map(int, ATT.split(".")))]  # noqa: SLF001
    assert st.by_dst[bytes(map(int, VICTIM.split(".")))] == {1: 1, 2: 1}
    d.on_flow(probe(ATT, VICTIM, 3, 66))  # ポート 1 は、まだ窓の中にいる(10 秒の探り): 1, 2, 3 で 3 個
    assert len(sink.alerts) == 1


def test_tick_keeps_a_source_exactly_one_window_old_and_drops_it_a_nanosecond_later() -> None:
    d, _ = ps(window_s=60)
    d.on_flow(probe(ATT, VICTIM, 80, 0))
    d.tick(60 * NS)
    assert d.tracked() == 1
    d.tick(60 * NS + 1)
    assert d.tracked() == 0


# ================================================================ syn_flood
def sf(loopback=frozenset(), **over):
    sink = Sink()
    return SynFloodDetector(SynFloodConfig(**over), sink, ctx(loopback)), sink


def feed(d, summaries) -> None:
    d.on_packets([None] * len(summaries), summaries)


def burst(sec: int, n: int, src_of, *, dst=VICTIM, dport_of=lambda i: 443, **kw):
    return [syn(sec + i / n, src_of(i), dst, sport=1024 + i, dport=dport_of(i), **kw) for i in range(n)]


def test_loopback_skip_applies_only_to_the_in_copy_on_the_loopback_interface() -> None:
    lo = frozenset({1})

    def run(direction, ifindex):
        d, sink = sf(lo, syn_per_s=50, sustain_s=1)
        feed(d, burst(1, 80, lambda i: "127.0.0.1", dst="127.0.0.1", direction=direction, ifindex=ifindex))
        d.close()
        return len(sink.alerts)

    assert run(Direction.IN, 1) == 0  # lo の IN の複製だけ数えない
    assert run(Direction.OUT, 1) == 1  # OUT は数える
    assert run(Direction.IN, 2) == 1  # lo 以外の IN は数える
    assert run(Direction.OUT, 2) == 1


def test_later_fragments_are_not_syns() -> None:
    d, sink = sf(syn_per_s=50, sustain_s=1)
    feed(d, burst(1, 80, lambda i: ATT, pflags=F_LATER_FRAGMENT))
    d.close()
    assert sink.alerts == []


def test_scan_like_boundary_is_twenty_ports_from_at_most_two_sources() -> None:
    def run(ports, srcs):
        d, sink = sf(syn_per_s=40, sustain_s=1)
        feed(d, burst(1, 60, lambda i: f"203.0.113.{i % srcs + 1}", dport_of=lambda i: 1000 + i % ports))
        d.close()
        return len(sink.alerts)

    assert run(19, 1) == 1  # 19 ポート: スキャンではない
    assert run(20, 1) == 0  # 20 ポート 1 台: スキャン
    assert run(20, 2) == 0
    assert run(20, 3) == 1  # 3 台以上なら flood
    assert run(25, 2) == 0


def test_many_sources_boundary_makes_the_alert_high_even_if_the_server_answers() -> None:
    def run(srcs):
        d, sink = sf(syn_per_s=60, sustain_s=1, many_sources=10)
        batch = burst(1, 100, lambda i: f"203.0.113.{i % srcs + 1}")
        batch += [synack(1.5 + i / 400, VICTIM, f"203.0.113.{i % srcs + 1}") for i in range(100)]  # 全部に答えている
        feed(d, sorted(batch, key=lambda s: s.ts_ns))
        d.close()
        return sink.alerts[0]

    assert run(9).severity == Severity.MEDIUM and run(9).details["response_ratio"] == 1.0
    assert run(10).severity == Severity.HIGH and run(10).details["sources"] == 10


def test_details_carry_the_thresholds_and_a_rounded_ratio() -> None:
    d, sink = sf(syn_per_s=60, sustain_s=1)
    batch = burst(1, 90, lambda i: ATT) + [synack(1.5 + i / 100, VICTIM, ATT) for i in range(30)]
    feed(d, sorted(batch, key=lambda s: s.ts_ns))
    d.close()
    det = sink.alerts[0].details
    assert det["response_ratio"] == 0.333 and det["synack_per_s"] == 30 and det["threshold"] == 60 and det["sustain_s"] == 1 and det["syn_per_s"] == 90


def test_source_set_is_capped_and_the_message_says_so() -> None:
    def run(n):
        d, sink = sf(syn_per_s=100, sustain_s=1)
        feed(d, burst(1, n, lambda i: f"{10 + i // 65536}.{(i >> 8) & 255}.{i & 255}.1"))
        d.close()
        return sink.alerts[0]

    a = run(1023)
    assert a.details["sources"] == 1023 and "1023 種類の送信元" in a.message and "1023以上" not in a.message
    a = run(1024)
    assert a.details["sources"] == 1024 and "1024以上" in a.message
    assert run(1500).details["sources"] == 1024


def test_synack_table_is_capped_by_max_targets() -> None:
    d, sink = sf(syn_per_s=60, sustain_s=1, max_targets=2)
    first = [synack(1.001, "10.0.0.201", "203.0.113.1"), synack(1.002, "10.0.0.202", "203.0.113.1")]  # 同じ秒に、表が満杯になる
    flood = burst(1, 90, lambda i: ATT) + [synack(1.5 + i / 200, VICTIM, ATT) for i in range(90)]
    feed(d, sorted(first + flood, key=lambda s: s.ts_ns))
    d.close()
    assert sink.alerts and sink.alerts[0].details["synack_per_s"] == 0  # 表に入れなかった応答は数えない


def test_tracked_counts_targets_and_streaks() -> None:
    d, _ = sf(syn_per_s=10, sustain_s=5)
    feed(d, burst(1, 20, lambda i: ATT, dst="10.0.0.5") + burst(1, 20, lambda i: ATT, dst="10.0.0.6") + burst(1, 20, lambda i: ATT, dst="10.0.0.7"))
    assert d.tracked() == 3  # この秒の宛先 3 つ
    feed(d, [syn(2, ATT, "10.0.0.5")])  # 1 秒目が確定: 連続の記録が 3 つ + この秒の宛先 1 つ
    assert d.tracked() == 4


# ================================================================ dns
def dd(loopback=frozenset(), **over):
    sink = Sink()
    return DnsAnomalyDetector(DnsAnomalyConfig(**over), sink, ctx(loopback)), sink


def feed_dns(d, pairs) -> None:
    d.on_packets([f for f, _ in pairs], [s for _, s in pairs])


def long_label(n: int, distinct: int = 40) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCD"
    return "".join(alphabet[i % distinct] for i in range(n))


def test_name_length_boundary() -> None:
    cfg = DnsAnomalyConfig()
    name = ".".join(["a" * 29] * 3 + ["a" * 30])
    assert len(name) == 120 and odd_reason(name, cfg) == ""
    assert odd_reason(name + "a", cfg) == "long_name"


def test_label_boundaries_length_hyphens_and_entropy() -> None:
    cfg = DnsAnomalyConfig()
    assert odd_reason(long_label(40) + ".com", cfg) == "random_label"
    assert odd_reason(long_label(39) + ".com", cfg) == ""  # 1 文字短い
    assert odd_reason(long_label(40)[:36] + "----" + ".com", cfg) == ""  # ハイフンがちょうど 10%: 単語をつないだ名前
    assert odd_reason(long_label(40)[:37] + "---" + ".com", cfg) == "random_label"  # 10% 未満
    flat = DnsAnomalyConfig(entropy_bits=3.0)
    eight = "".join("abcdefgh"[i % 8] for i in range(40))  # 8 種類が同数: エントロピーはちょうど 3.0
    assert odd_reason(eight + ".com", flat) == "random_label"  # 以上
    assert odd_reason(eight + ".com", DnsAnomalyConfig(entropy_bits=3.01)) == ""


def test_only_udp_port_53_with_a_readable_payload_is_looked_at() -> None:
    from detect_builders import frame_for

    names = [f"{long_label(40, 36)}{i}.t.com" for i in range(5)]
    msgs = [dnsb.simple_query(n) for n in names]

    def run(make):
        d, sink = dd(odd_names=3)
        for i, m in enumerate(msgs):
            s = make(1 + i * 0.1, m)
            feed_dns(d, [(frame_for(s, m), s)])
        return len(sink.alerts)

    assert run(lambda t, m: pkt(t, "10.0.0.5", 40000, "10.0.0.1", 53, proto=17, payload=len(m))) > 0  # 対照: 普通の DNS は見る
    assert run(lambda t, m: pkt(t, "10.0.0.5", 40000, "10.0.0.1", 53, proto=6, payload=len(m), payload_off=54)) == 0  # TCP は対象外
    assert run(lambda t, m: pkt(t, "10.0.0.5", 40000, "10.0.0.1", 5353, proto=17, payload=len(m))) == 0  # UDP でもポートが違う
    assert run(lambda t, m: pkt(t, "10.0.0.5", 40000, "10.0.0.1", 53, proto=17, payload=len(m), payload_off=0)) == 0  # 中身が読めない


def test_a_response_from_port_53_is_looked_at_even_if_the_other_port_is_not_53() -> None:
    rnd = random.Random(2)
    d, sink = dd(nxdomain_burst=5)
    feed_dns(d, [dns_nx_pkt(1 + i * 0.1, "10.0.0.5", f"x{rnd.randrange(10**9)}.example.com", dport=33333) for i in range(5)])
    assert [a.kind for a in sink.alerts] == ["nxdomain_burst"]


def test_loopback_and_fragments_are_skipped_asymmetrically() -> None:
    lo = frozenset({1})
    rnd = random.Random(3)
    names = [f"{long_label(40, 36)}{rnd.randrange(10**6)}.t.com" for _ in range(5)]

    def run(direction, ifindex, pflags=0):
        d, sink = dd(lo, odd_names=3)
        feed_dns(d, [dns_query_pkt(1 + i * 0.1, "10.0.0.5", n, direction=direction, ifindex=ifindex, pflags=pflags) for i, n in enumerate(names)])
        return len(sink.alerts)

    assert run(Direction.IN, 1) == 0 and run(Direction.OUT, 1) > 0 and run(Direction.IN, 2) > 0
    assert run(Direction.OUT, 1, F_FRAGMENT) == 0 and run(Direction.OUT, 1, F_LATER_FRAGMENT) == 0


def test_undecodable_dns_is_counted_not_raised() -> None:
    d, sink = dd()
    feed_dns(d, [dns_pkt(1 + i, "10.0.0.5", "10.0.0.1", b"\x00\x01garbage") for i in range(3)])
    assert d.undecodable == 3 and sink.alerts == []


def test_window_boundaries_are_inclusive_for_odd_names_and_nxdomain() -> None:
    def odd(gap):
        d, sink = dd(odd_names=2, window_s=10)
        feed_dns(d, [dns_query_pkt(0, "10.0.0.5", long_label(60) + ".a.com"), dns_query_pkt(gap, "10.0.0.5", long_label(60) + ".b.com")])
        return len(sink.alerts)

    assert odd(10.0) == 1 and odd(10.001) == 0

    def nx(gap):
        d, sink = dd(nxdomain_burst=2, window_s=10)
        feed_dns(d, [dns_nx_pkt(0, "10.0.0.5", "a.example.com"), dns_nx_pkt(gap, "10.0.0.5", "b.example.com")])
        return len(sink.alerts)

    assert nx(10.0) == 1 and nx(10.001) == 0


def test_counts_are_capped_at_four_times_the_threshold_and_severity_turns_high_at_three_times() -> None:
    rnd = random.Random(4)
    d, sink = dd(odd_names=10)
    feed_dns(d, [dns_query_pkt(1 + i * 0.001, "10.0.0.5", f"{long_label(60)}{i}.t.com") for i in range(200)])
    counts = [(a.details["count"], a.severity) for a in sink.alerts]
    assert max(c for c, _ in counts) == 40
    assert [s for c, s in counts if c == 29] == [Severity.MEDIUM] and [s for c, s in counts if c == 30] == [Severity.HIGH]
    d, sink = dd(nxdomain_burst=10)
    feed_dns(d, [dns_nx_pkt(1 + i * 0.001, "10.0.0.5", f"n{rnd.randrange(10**9)}.example.com") for i in range(200)])
    counts = [(a.details["count"], a.severity) for a in sink.alerts]
    assert max(c for c, _ in counts) == 40
    assert [s for c, s in counts if c == 29] == [Severity.MEDIUM] and [s for c, s in counts if c == 30] == [Severity.HIGH]


def test_samples_are_short() -> None:
    d, sink = dd(odd_names=1, max_name_len=60)
    feed_dns(d, [dns_query_pkt(1, "10.0.0.5", "a" * 50 + "." + "b" * 50 + ".com")])
    assert [len(s) for s in sink.alerts[0].details["samples"]] == [80] and sink.alerts[0].details["reason"] == "long_name"


def test_half_distinct_names_is_enough_but_fewer_is_a_repeating_bug() -> None:
    def run(distinct):
        d, sink = dd(nxdomain_burst=10)
        feed_dns(d, [dns_nx_pkt(1 + i * 0.1, "10.0.0.5", f"n{i % distinct}.example.com") for i in range(10)])
        return sink.alerts

    assert len(run(5)) == 1 and run(5)[0].details["distinct_names"] == 5
    assert run(4) == []


def test_query_flood_rate_is_inclusive_and_needs_consecutive_seconds() -> None:
    def run(per_s, seconds):
        d, sink = dd(queries_per_s=20, sustain_s=3)
        pk = []
        for sec in seconds:
            pk += [dns_query_pkt(sec + i / per_s, "10.0.0.5", f"w{i}.example.com") for i in range(per_s)]
        feed_dns(d, pk)
        d.close()
        return sink.alerts

    a = run(20, [1, 2, 3])
    assert len(a) == 1 and a[0].kind == "query_flood" and a[0].details["seconds"] == 3 and a[0].ts_ns == 4 * NS - 1
    assert run(19, [1, 2, 3]) == []  # 毎秒 1 回足りない
    assert run(20, [1, 2, 4]) == [] and run(20, [1, 3, 5]) == []  # 連続していない
    assert len(run(20, [1, 2, 3, 4])) == 2 and [x.details["seconds"] for x in run(20, [1, 2, 3, 4])] == [3, 4]


def test_dns_tick_boundary_and_tracked_sum() -> None:
    d, _ = dd(window_s=60)
    feed_dns(d, [dns_nx_pkt(0, "10.0.0.5", "a.example.com"), dns_query_pkt(0.5, "10.0.0.6", "b.example.com")])
    assert d.tracked() == len(d._clients) + len(d._qcount) == 2  # noqa: SLF001
    d.tick(60 * NS)
    assert len(d._clients) == 1  # noqa: SLF001  (0 秒のクライアントは、ちょうど 1 窓前なので残る)
    d.tick(60 * NS + 1)
    assert len(d._clients) == 0  # noqa: SLF001


# ================================================================ beacon
def bd(**over):
    sink = Sink()
    return BeaconDetector(BeaconConfig(**over), sink, ctx()), sink


def beacons(d, gaps, *, start=0.0):
    t = start
    d.on_flow(flow("10.0.0.5", "198.51.100.9", dport=8443, start=t, end=t + 0.1, answered=True))
    for g in gaps:
        t += g
        d.on_flow(flow("10.0.0.5", "198.51.100.9", dport=8443, start=t, end=t + 0.1, answered=True))


def test_regularity_of_short_and_degenerate_series() -> None:
    inf = float("inf")
    assert regularity([0, 10 * NS]) == (0.0, inf)
    assert regularity([0, 60 * NS, 120 * NS]) == (60.0, 0.0)  # 間隔 2 つ(時刻 3 つ)から計算できる
    assert regularity([0, NS, 2 * NS, 3 * NS]) == (1.0, 0.0)  # 中央値 1 秒でも計算する
    assert regularity([5, 5, 5, 5]) == (0.0, inf)  # 間隔 0


def test_min_interval_is_inclusive_and_nearer_connections_are_one_group() -> None:
    d, sink = bd(min_events=4, min_interval_s=10, max_interval_s=100)
    beacons(d, [10, 10, 10])  # ちょうど 10 秒おき
    assert len(sink.alerts) == 1
    d, sink = bd(min_events=4, min_interval_s=10, max_interval_s=100)
    beacons(d, [9.999] * 3)
    assert sink.alerts == []  # 同じまとまりとして 1 回に数える


def test_max_interval_is_inclusive() -> None:
    d, sink = bd(min_events=4, min_interval_s=10, max_interval_s=100)
    beacons(d, [100, 100, 100])
    assert len(sink.alerts) == 1
    d, sink = bd(min_events=4, min_interval_s=10, max_interval_s=100)
    beacons(d, [100.5] * 3)
    assert sink.alerts == []


def test_jitter_limit_is_inclusive_and_tight_beacons_are_medium() -> None:
    d, sink = bd(min_events=6, max_jitter=0.15, min_interval_s=10, max_interval_s=1000)
    beacons(d, [85, 115, 85, 115, 100])  # 中央値 100、MAD 15 → ばらつき ちょうど 0.15
    assert len(sink.alerts) == 1 and sink.alerts[0].details["jitter"] == 0.15 and sink.alerts[0].severity == Severity.LOW
    d, sink = bd(min_events=6, max_jitter=0.15, min_interval_s=10, max_interval_s=1000)
    beacons(d, [84, 116, 84, 116, 100])  # 0.16
    assert sink.alerts == []
    d, sink = bd(min_events=6, max_jitter=0.75, min_interval_s=10, max_interval_s=1000)
    beacons(d, [75, 125, 75, 125, 100])  # ばらつき 0.25 = 上限 0.75 の 3 分の 1 ちょうど
    assert sink.alerts[0].severity == Severity.MEDIUM
    d, sink = bd(min_events=6, max_jitter=0.75, min_interval_s=10, max_interval_s=1000)
    beacons(d, [74, 126, 74, 126, 100])  # 0.26: 3 分の 1 を超える
    assert sink.alerts[0].severity == Severity.LOW


def test_alert_details_are_rounded_and_complete() -> None:
    d, sink = bd(min_events=6, min_interval_s=10, max_interval_s=1000)
    beacons(d, [98.76544, 101.23456, 98.76544, 101.23456, 100])
    det = sink.alerts[0].details
    assert det["events"] == 6 and det["port"] == 8443 and det["jitter"] == 0.0123 and det["median_interval_s"] == 100.0 and det["max_jitter"] == 0.15
    assert det["median_c2s_bytes"] == 200


def test_beacon_tick_boundary() -> None:
    d, _ = bd(expire_s=100)
    d.on_flow(flow("10.0.0.5", "198.51.100.9", dport=8443, start=0, end=5))
    d.tick(105 * NS)
    assert d.tracked() == 1
    d.tick(105 * NS + 1)
    assert d.tracked() == 0


# ================================================================ bad_ip
def bad(*items, **over):
    sink = Sink()
    return BadIpDetector(BadIpConfig(**over), sink, ctx(), bad=parse_set(list(items or ["203.0.113.66"]))), sink


BAD, HOME = "203.0.113.66", "10.0.0.5"


def test_report_interval_is_exactly_a_minute_and_symmetric_in_time() -> None:
    d, sink = bad()
    feed(d, [syn(100, HOME, BAD)])
    feed(d, [syn(159.999, HOME, BAD)])
    assert len(sink.alerts) == 1  # 1 分たたない
    feed(d, [syn(160, HOME, BAD)])
    assert len(sink.alerts) == 2  # ちょうど 1 分: もう一度
    feed(d, [syn(130, HOME, BAD)])  # 時刻が前後して届いた: 30 秒差なので、これも「たたない」
    assert len(sink.alerts) == 2
    assert d.hits == 2


def test_the_contact_alert_uses_the_listed_packet_and_names_the_other_party() -> None:
    d, sink = bad()
    other = pkt(5.0, "10.0.0.77", 1234, "10.0.0.78", 80, flags=ACK, payload=10)  # 一覧と関係の無い通信が先にある
    to_bad = pkt(6.0, HOME, 40000, BAD, 443, flags=ACK, payload=10)
    feed(d, [other, to_bad])
    a = sink.alerts[0]
    assert (a.kind, a.src, a.dst, a.ts_ns, a.details["dport"]) == ("contact", BAD, HOME, 6 * NS, 443)
    d, sink = bad()
    from_bad = pkt(7.0, BAD, 443, HOME, 40000, flags=ACK, payload=10)
    feed(d, [other, from_bad])
    a = sink.alerts[0]
    assert (a.kind, a.src, a.dst, a.ts_ns, a.details["sport"]) == ("contact", BAD, HOME, 7 * NS, 443)


def test_the_reported_table_holds_exactly_its_limit(monkeypatch) -> None:
    import netsentinel.detect.badip as mod

    monkeypatch.setattr(mod, "_MAX_REPORTED", 5)
    d, _ = bad("203.0.113.0/24")
    for i in range(1, 30):
        feed(d, [syn(i * 100.0, HOME, f"203.0.113.{i}")])
    assert d.tracked() == 5


# ================================================================ iplist / netset
def test_list_examples_are_three_short_lines_and_a_single_garbage_line_is_an_error(tmp_path) -> None:
    p = tmp_path / "l.txt"
    p.write_text("1.1.1.1\n" + "".join(f"junk{i}\n" for i in range(10)) + "x" * 100 + "\n")
    p.chmod(0o644)
    st = load_ip_list(str(p), IpSet())
    assert st.entries == 1 and st.skipped == 11 and st.examples == ("junk0", "junk1", "junk2")
    q = tmp_path / "q.txt"
    q.write_text("y" * 100 + "\n")
    q.chmod(0o644)
    with pytest.raises(ConfigError) as e:
        load_ip_list(str(q), IpSet())
    assert "y" * 60 in str(e.value) and "y" * 61 not in str(e.value)  # 例は 60 文字まで
    z = tmp_path / "z.txt"
    z.write_text("# only comments\n\n; and this\n")
    z.chmod(0o644)
    assert load_ip_list(str(z), IpSet()).entries == 0  # 読めない行が 0 件なら、空でもエラーにしない


def test_open_error_names_the_file_and_the_reason(tmp_path) -> None:
    with pytest.raises(ConfigError) as e:
        load_ip_list(str(tmp_path / "missing.txt"), IpSet())
    assert "missing.txt" in str(e.value) and "開けません" in str(e.value) and "No such file" in str(e.value)


def test_size_limit_is_inclusive_at_stat_time_and_at_read_time(tmp_path, monkeypatch) -> None:
    import netsentinel.detect.iplist as mod

    p = tmp_path / "l.txt"
    p.write_text("1.1.1.1\n2.2.2.2\n")  # 16 バイト
    p.chmod(0o644)
    monkeypatch.setattr(mod, "MAX_BYTES", 16)
    assert load_ip_list(str(p), IpSet()).entries == 2  # ちょうど上限: 読める
    monkeypatch.setattr(mod, "MAX_BYTES", 15)
    with pytest.raises(ConfigError):
        load_ip_list(str(p), IpSet())  # 1 バイト超過(stat で分かる)
    # stat が小さく見えても(読んでいる最中に伸びた場合)、読んだ量で止める
    real = os.fstat

    class Fake:
        def __init__(self, st) -> None:
            self.st_mode, self.st_size = st.st_mode, 0

    monkeypatch.setattr(mod.os, "fstat", lambda fd: Fake(real(fd)))
    with pytest.raises(ConfigError):
        load_ip_list(str(p), IpSet())
    monkeypatch.setattr(mod, "MAX_BYTES", 16)
    assert load_ip_list(str(p), IpSet()).entries == 2


def test_ipset_limits_and_mapped_networks() -> None:
    with pytest.raises(ValueError):
        IpSet(max_entries=0)
    s = IpSet(max_entries=1)
    s.add_text("1.2.3.4")
    with pytest.raises(ValueError):
        s.add_text("5.6.7.8")
    m = parse_set(["::ffff:0.0.0.0/96"])  # IPv4 全体の別の書き方
    assert bytes([8, 8, 8, 8]) in m and bytes([10, 0, 0, 1]) in m
    n = parse_set(["::ffff:192.0.2.0/120"])
    assert bytes([192, 0, 2, 77]) in n and bytes([192, 0, 3, 1]) not in n


# ================================================================ engine / base
def test_base_detector_defaults() -> None:
    d = Detector(lambda a: None, ctx())
    assert d.cooldown_s == 300.0 and d.tracked() == 0


def test_detect_stats_start_at_zero() -> None:
    s = DetectStats()
    assert (s.alerts, s.suppressed_cooldown, s.suppressed_allowlist, s.errors, s.sink_errors, s.disabled) == (0, 0, 0, 0, 0, ())


def mk(ts: float, *, detector="x", sev=Severity.MEDIUM, src="1.1.1.1", dst="2.2.2.2") -> Alert:
    return Alert(round(ts * NS), detector, "k", sev, src, dst, "m", {})


def bare():
    sink = Sink()
    return DetectionEngine(DetectConfig(), on_alert=[sink], detectors=[]), sink


def test_unknown_detectors_get_a_five_minute_cooldown_and_the_first_alert_has_no_suppressed_count() -> None:
    eng, sink = bare()
    eng._emit(mk(0))  # noqa: SLF001
    assert "suppressed" not in sink.alerts[0].details
    eng._emit(mk(299.999))  # noqa: SLF001
    assert len(sink.alerts) == 1
    eng._emit(mk(300))  # noqa: SLF001
    assert len(sink.alerts) == 2 and sink.alerts[1].details["suppressed"] == 1


def test_cooldown_records_are_forgotten_after_twice_the_longest_cooldown() -> None:
    eng, _ = bare()
    eng._emit(mk(100))  # noqa: SLF001
    eng.tick(500 * NS)
    assert len(eng._last) == 1  # noqa: SLF001  (既定 300 秒の 2 倍 = 600 秒までは残す)
    eng.tick(700 * NS)
    assert len(eng._last) == 1  # noqa: SLF001
    eng.tick(700 * NS + 1)
    assert len(eng._last) == 0  # noqa: SLF001


def test_the_horizon_follows_the_configured_cooldowns() -> None:
    class Quick(Detector):
        name = "quick"
        cooldown_s = 10.0

    eng = DetectionEngine(DetectConfig(), detectors=[Quick(lambda a: None, ctx())])
    eng._emit(mk(100, detector="quick"))  # noqa: SLF001
    eng.tick(120 * NS)
    assert len(eng._last) == 1  # noqa: SLF001
    eng.tick(120 * NS + 1)
    assert len(eng._last) == 0  # noqa: SLF001


def test_a_detector_is_disabled_after_exactly_five_consecutive_failures() -> None:
    assert MAX_CONSECUTIVE_ERRORS == 5

    class Flaky(Detector):
        name = "flaky"
        wants_flows = True
        fail = True

        def on_flow(self, record) -> None:
            if self.fail:
                raise RuntimeError("x")

    f = Flaky(lambda a: None, ctx())
    eng = DetectionEngine(DetectConfig(), detectors=[f])
    for _ in range(4):
        eng.on_flow(None)  # type: ignore[arg-type]
    assert eng.stats().disabled == () and eng.stats().errors == 4
    f.fail = False
    eng.on_flow(None)  # type: ignore[arg-type]  # 成功すると、連続の数は 0 に戻る
    f.fail = True
    for _ in range(4):
        eng.on_flow(None)  # type: ignore[arg-type]
    assert eng.stats().disabled == ()
    eng.on_flow(None)  # type: ignore[arg-type]
    assert eng.stats().disabled == ("flaky",)


def test_beacon_merges_connections_closer_than_min_interval_into_one_group() -> None:
    d, sink = bd(min_events=6, min_interval_s=10, max_interval_s=100)
    t = 0.0
    for _ in range(6):  # 30 秒ごとに、5 秒あけて 2 回つなぐ(再試行・並列接続)
        for off in (0.0, 5.0):
            d.on_flow(flow("10.0.0.5", "198.51.100.9", dport=8443, start=t + off, end=t + off + 0.1))
        t += 30
    assert len(sink.alerts) == 1 and sink.alerts[0].details["median_interval_s"] == 30.0 and sink.alerts[0].details["events"] == 6


def test_beacon_median_is_rounded_to_milliseconds() -> None:
    d, sink = bd(min_events=6, min_interval_s=10, max_interval_s=1000)
    beacons(d, [100.12345] * 5)
    assert sink.alerts[0].details["median_interval_s"] == 100.123


def test_dns_flood_streak_restarts_from_one_after_a_gap() -> None:
    d, sink = dd(queries_per_s=20, sustain_s=3)
    pk = []
    for sec in (1, 2, 4, 5, 6):
        pk += [dns_query_pkt(sec + i / 20, "10.0.0.5", f"w{i}.example.com") for i in range(20)]
    feed_dns(d, pk)
    d.close()
    assert [a.details["seconds"] for a in sink.alerts] == [3] and sink.alerts[0].ts_ns == 7 * NS - 1  # 6 秒目で初めて 3 秒続いた


def test_hyphen_share_is_measured_against_ten_percent_of_the_label() -> None:
    cfg = DnsAnomalyConfig()
    label = long_label(42)[:38] + "----"  # 42 文字のうち 4 個(9.5%)
    assert odd_reason(label + ".com", cfg) == "random_label"
    label = long_label(40)[:36] + "----"  # 40 文字のうち 4 個(ちょうど 10%)
    assert odd_reason(label + ".com", cfg) == ""


def test_blocklist_size_limit_is_64_mib() -> None:
    from netsentinel.detect.iplist import MAX_BYTES as REAL

    assert REAL == 64 * 1024 * 1024 == 67_108_864
