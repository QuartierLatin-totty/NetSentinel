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
