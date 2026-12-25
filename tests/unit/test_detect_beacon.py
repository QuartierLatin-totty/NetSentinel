"""ビーコニングの検知: 一定間隔の C2 風の通信は出し、人の操作・更新確認・ばらばらの通信・内部通信は出さない。"""

from __future__ import annotations

import random

import pytest
from detect_builders import NS, Sink, ctx, flow

from netsentinel.core.models import Severity
from netsentinel.detect.beacon import BeaconDetector, regularity
from netsentinel.detect.config import BeaconConfig

C2 = "198.51.100.77"


def det(**over):
    sink = Sink()
    return BeaconDetector(BeaconConfig(**over), sink, ctx()), sink


def beacon_flows(d, n: int, interval: float, *, jitter: float = 0.0, seed: int = 1, client="10.0.0.5", server=C2, dport=443, proto=6, t0=1000.0):
    rnd = random.Random(seed)
    t = t0
    for i in range(n):
        d.on_flow(flow(client, server, dport=dport, proto=proto, start=t, end=t + 0.5, flow_id=i + 1, sport=40000 + i))
        t += interval * (1 + rnd.uniform(-jitter, jitter))


def test_regular_beacon_fires_when_enough_events_are_seen() -> None:
    d, sink = det(min_events=10)
    beacon_flows(d, 9, 60)
    assert sink.alerts == []
    beacon_flows(d, 1, 60, t0=1000 + 9 * 60)
    a = sink.alerts[0]
    assert (a.detector, a.kind, a.src, a.dst) == ("beacon", "tcp", "10.0.0.5", C2)
    assert a.severity == Severity.MEDIUM  # 完全に規則的
    assert a.details["port"] == 443 and a.details["events"] == 10 and a.details["median_interval_s"] == 60.0 and a.details["jitter"] == 0.0
    assert "ビーコニング" in a.message and "60" in a.message


def test_jitter_within_the_limit_is_detected_but_only_low() -> None:
    d, sink = det(min_events=10, max_jitter=0.15)
    beacon_flows(d, 30, 120, jitter=0.12, seed=3)
    assert sink.alerts and all(a.severity == Severity.LOW for a in sink.alerts[:1])
    assert 0.0 < sink.alerts[0].details["jitter"] <= 0.15


def test_random_intervals_are_not_a_beacon() -> None:
    rnd = random.Random(9)
    d, sink = det()
    t = 0.0
    for i in range(300):
        t += rnd.expovariate(1 / 90)  # 人の操作のような、ばらばらの間隔
        d.on_flow(flow(start=t, end=t + 1, server=C2, flow_id=i))
    assert sink.alerts == []


def test_one_outlier_does_not_hide_a_beacon() -> None:
    d, sink = det(min_events=10)
    t = 1000.0
    for i in range(14):
        d.on_flow(flow(start=t, end=t + 1, server=C2, flow_id=i, sport=40000 + i))
        t += 60 if i != 6 else 900  # 1 回だけ間が空いた
    assert sink.alerts


def test_interval_outside_the_allowed_range_is_ignored() -> None:
    d2, sink2 = det(min_events=5, min_interval_s=10, max_interval_s=3600, expire_s=20000)
    beacon_flows(d2, 8, 5000)  # 5000 秒おき: 範囲外
    assert sink2.alerts == []
    d3, sink3 = det(min_events=5, min_interval_s=10, max_interval_s=3600, expire_s=20000)
    beacon_flows(d3, 8, 3600)  # ちょうど上限: 範囲内(含む)
    assert len(sink3.alerts) == 1


def test_close_connections_are_merged_into_one_event() -> None:
    d, sink = det(min_events=6, min_interval_s=10)
    t = 0.0
    for i in range(12):
        for k in range(3):  # 並列に 3 本ずつ張る(1 秒以内)
            d.on_flow(flow(start=t + k * 0.3, end=t + 2, server=C2, flow_id=i * 3 + k, sport=40000 + i * 3 + k))
        t += 60
    assert len(sink.alerts) == 1 and sink.alerts[0].details["events"] == 6
    assert sink.alerts[0].details["median_interval_s"] == 60.0


def test_only_internal_to_external_is_considered() -> None:
    d, sink = det(min_events=5)
    beacon_flows(d, 10, 60, client="10.0.0.5", server="10.0.0.9")  # 内部 → 内部
    beacon_flows(d, 10, 60, client="198.51.100.20", server="10.0.0.5")  # 外部 → 内部(監視サービスのような、外から来る定期接続)
    assert sink.alerts == [] and d.tracked() == 0


def test_ports_that_are_periodic_by_design_are_skipped() -> None:
    d, sink = det(min_events=5)
    for port in (53, 123, 5353, 67, 68, 1900):
        beacon_flows(d, 10, 64, dport=port, proto=17)
    assert sink.alerts == [] and d.tracked() == 0
    d2, sink2 = det(min_events=5, ignore_ports=())
    beacon_flows(d2, 10, 64, dport=123, proto=17)
    assert len(sink2.alerts) == 1 and sink2.alerts[0].kind == "udp"


def test_midstream_and_unsupported_protocols_are_skipped() -> None:
    d, sink = det(min_events=4)
    t = 0.0
    for i in range(10):
        d.on_flow(flow(start=t, end=t + 1, server=C2, midstream=True, flow_id=i))
        d.on_flow(flow(start=t, end=t + 1, server=C2, proto=1, flow_id=100 + i))
        t += 60
    assert sink.alerts == [] and d.tracked() == 0


def test_pairs_are_tracked_separately_by_destination_and_port() -> None:
    d, sink = det(min_events=5)
    rnd = random.Random(2)
    t = 0.0
    for i in range(40):  # 10 個の宛先に、ばらばらに
        d.on_flow(flow(start=t, end=t + 1, server=f"198.51.100.{i % 10 + 1}", dport=443 + i % 2, flow_id=i))
        t += rnd.uniform(11, 200)
    assert sink.alerts == []
    # 同じ宛先でも、ポートが違えば別の組
    d2, sink2 = det(min_events=5)
    t = 0.0
    for i in range(12):
        d2.on_flow(flow(start=t, end=t + 1, server=C2, dport=443 + i % 2, flow_id=i))  # 交互のポート
        t += 60
    assert d2.tracked() == 2  # 組は 2 つ(各 6 回、間隔 120 秒)に分かれる
    assert len(sink2.alerts) == 2 and {a.details["port"] for a in sink2.alerts} == {443, 444}


def test_state_is_bounded() -> None:
    d, _ = det(max_pairs=200)
    for i in range(5000):
        d.on_flow(flow(start=i, end=i + 1, server=f"198.51.{i // 250 % 250}.{i % 250 + 1}", flow_id=i))
    assert d.tracked() == 200
    d.on_flow(flow(start=10_000, end=10_001, server=C2))
    assert d.tracked() == 200


def test_events_per_pair_are_bounded() -> None:
    d, _ = det(max_events=20, min_events=10)
    beacon_flows(d, 500, 60)
    pair = next(iter(d._pairs.values()))  # noqa: SLF001
    assert len(pair.times) == 20 and len(pair.c2s) == 20


def test_idle_pairs_expire_on_tick() -> None:
    d, _ = det(expire_s=7200)
    beacon_flows(d, 3, 60, t0=0)
    assert d.tracked() == 1
    d.tick(int(7000 * NS))
    assert d.tracked() == 1
    d.tick(int(7400 * NS))
    assert d.tracked() == 0


def test_regularity_function() -> None:
    t = lambda *secs: [round(s * NS) for s in secs]  # noqa: E731
    assert regularity(t(0, 60, 120, 180)) == (60.0, 0.0)
    assert regularity(t(0, 60)) == (0.0, float("inf")) and regularity([]) == (0.0, float("inf"))
    med, jit = regularity(t(0, 50, 110, 160, 220))  # 間隔 50, 60, 50, 60
    assert med == 55.0 and abs(jit - 5 / 55) < 1e-12
    assert regularity(t(5, 5, 5))[1] == float("inf")  # 間隔 0
    med, jit = regularity(t(0, 60, 120, 180, 240, 1140))  # 外れ値(900 秒)が 1 つ
    assert med == 60.0 and jit == 0.0  # MAD は外れ値に引きずられない


@pytest.mark.parametrize("bad", [dict(min_events=3), dict(min_events=70), dict(max_jitter=0), dict(max_jitter=1), dict(min_interval_s=100, max_interval_s=50),
                                 dict(max_pairs=0), dict(ignore_ports=(70000,)), dict(cooldown_s=0)])
def test_config_validation(bad) -> None:
    with pytest.raises(ValueError):
        BeaconConfig(**bad)


def test_a_beacon_is_reported_once_until_the_pattern_breaks_and_returns() -> None:
    d, sink = det(min_events=6)
    beacon_flows(d, 30, 60)
    assert len(sink.alerts) == 1  # 続いている間は 1 回だけ
    t = 1000 + 30 * 60
    rnd = random.Random(4)
    for i in range(40):  # 規則性が崩れる(間隔がばらばら)
        t += rnd.uniform(15, 900)
        d.on_flow(flow(start=t, end=t + 1, server=C2, flow_id=900 + i))
    assert len(sink.alerts) == 1
    for i in range(40):  # 再び規則的になる
        t += 60
        d.on_flow(flow(start=t, end=t + 1, server=C2, flow_id=1000 + i))
    assert len(sink.alerts) == 2


# ---------------------------------------------------------------- Step 21: 送信サイズのそろい具合・名前(SNI)ごとの組
def _sized(d, sizes, interval=60.0, server=C2, t0=1000.0):
    for i, size in enumerate(sizes):
        d.on_flow(flow("10.0.0.5", server, start=t0 + i * interval, end=t0 + i * interval + 0.5, flow_id=i + 1, sport=40000 + i, c2s_bytes=size))


def test_uniform_send_sizes_raise_the_confidence_one_step_and_are_in_the_evidence() -> None:
    from netsentinel.core.models import Confidence

    jittery = random.Random(4)
    d, sink = det(min_events=10)
    _sized(d, [500] * 10)
    d2, sink2 = det(min_events=10)
    _sized(d2, [jittery.choice((80, 900, 5000, 200, 40000)) for _ in range(10)])
    a, b = sink.alerts[0], sink2.alerts[0]
    assert a.details["features"]["size_uniform"] is True and a.details["features"]["size_jitter"] == 0.0 and "送信サイズもほぼ一定" in a.message
    assert b.details["features"]["size_uniform"] is False and "送信サイズ" not in b.message
    assert int(a.confidence) == min(int(b.confidence) + 1, int(Confidence.HIGH)) and a.confidence > b.confidence


def test_size_spread_edge_cases() -> None:
    from netsentinel.detect.beacon import size_spread

    assert size_spread([]) == size_spread([5, 5]) == float("inf") and size_spread([0, 0, 0]) == float("inf")
    assert size_spread([100, 100, 100]) == 0.0 and 0 < size_spread([100, 110, 90, 400]) < 0.2


def _hello(sni: str | None, sport: int, server: str, *, ech: bool = False):
    from detect_builders import a
    from tls_builders import client_hello

    from netsentinel.analysis.tls import parse_client_hello
    from netsentinel.core.models import TlsEvent

    return TlsEvent(0, a("10.0.0.5"), a(server), sport, 443, hello=parse_client_hello(client_hello(sni=sni, ech=ech)))


def _named(d, n: int, servers, sni: str | None = "api.c2.example", interval=60.0, ech=False, t0=1000.0):
    for i in range(n):
        srv = servers[i % len(servers)]
        d.on_tls([_hello(sni, 40000 + i, srv, ech=ech)])
        d.on_flow(flow("10.0.0.5", srv, start=t0 + i * interval, end=t0 + i * interval + 0.5, flow_id=i + 1, sport=40000 + i, c2s_bytes=300))


def test_beacon_to_one_name_over_changing_addresses_is_found_by_name_only() -> None:
    d, sink = det(min_events=10)
    _named(d, 12, [f"198.51.100.{i}" for i in range(10, 30)])  # 毎回違うアドレス: アドレスの組では 1 回ずつしか見えない
    assert sink.kinds() == ["tcp_sni"]
    a = sink.alerts[0]
    assert a.subject == "api.c2.example" and a.details["sni"] == "api.c2.example" and a.details["addresses"] >= 2 and a.severity == Severity.MEDIUM
    assert "名前は同じ" in a.message and a.details["median_interval_s"] == 60.0 and a.details["features"]["size_uniform"] is True


def test_a_stable_address_is_reported_by_the_address_pair_only_not_twice() -> None:
    d, sink = det(min_events=10)
    _named(d, 14, [C2])
    assert sink.kinds() == ["tcp"]


def test_name_pairs_ignore_ech_missing_sni_by_name_off_and_irregular_traffic() -> None:
    servers = [f"198.51.100.{i}" for i in range(10, 30)]
    for kw, sni, ech in ((dict(), "api.c2.example", True), (dict(), None, False), (dict(by_name=False), "api.c2.example", False)):
        d, sink = det(min_events=10, **kw)
        _named(d, 12, servers, sni=sni, ech=ech)
        assert sink.alerts == [], (kw, sni, ech)
    d, sink = det(min_events=10)
    rnd = random.Random(2)
    t = 1000.0
    for i in range(30):
        srv = servers[i % 20]
        d.on_tls([_hello("www.example.com", 40000 + i, srv)])
        d.on_flow(flow("10.0.0.5", srv, start=t, end=t + 0.5, flow_id=i + 1, sport=40000 + i))
        t += rnd.uniform(15, 900)
    assert sink.alerts == []


def test_name_state_is_bounded_and_dropped_with_the_flow() -> None:
    d, _ = det(max_pairs=5)
    for i in range(300):
        d.on_tls([_hello(f"n{i}.example", 40000 + i, "198.51.100.9")])
    assert d.tracked() <= 300 and len(d._sni) <= 16384  # noqa: SLF001
    d2, _ = det(max_pairs=5)
    for i in range(100):
        srv = f"198.51.{i // 250}.{i % 250 + 1}"
        d2.on_tls([_hello(f"n{i}.example", 40000 + i, srv)])
        d2.on_flow(flow("10.0.0.5", srv, start=1000 + i * 100, end=1000 + i * 100 + 1, flow_id=i + 1, sport=40000 + i))
    assert len(d2._sni) == 0 and len(d2._name_pairs) <= 5 and len(d2._pairs) <= 5  # noqa: SLF001
    d2.tick(10**18)
    assert d2.tracked() == 0


def test_beacon_alerts_never_become_response_proposals() -> None:
    from dataclasses import replace

    from netsentinel.response.config import ResponseConfig, RuleConfig
    from netsentinel.response.decide import decide

    d, sink = det(min_events=10)
    _named(d, 12, [f"198.51.100.{i}" for i in range(10, 30)])
    cfg = ResponseConfig(mode="auto", ttl_s=600, beacon=RuleConfig(True, 1, 0))
    # 名前ごとの検知は、相手のアドレスが 1 つに決まらないので、遮断の提案にしない(アドレスごとの tcp の既存の動作は、そのまま)
    assert decide(replace(sink.alerts[0], severity=Severity.HIGH), cfg, frozenset({"10.0.0.5"})).skip == "no_rule"
    d2, sink2 = det(min_events=10)
    _named(d2, 12, [C2])
    assert sink2.kinds() == ["tcp"] and decide(sink2.alerts[0], cfg, frozenset({"10.0.0.5"})).proposals


def test_config_for_the_new_keys() -> None:
    for bad in (dict(max_size_jitter=0), dict(max_size_jitter=1.0)):
        with pytest.raises(ValueError):
            BeaconConfig(**bad)
    assert BeaconConfig().by_name and BeaconConfig().max_size_jitter == 0.2 and BeaconDetector(BeaconConfig(by_name=False), Sink(), ctx()).wants_tls is False
