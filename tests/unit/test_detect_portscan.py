"""ポートスキャンの検知: 合成した攻撃(縦・横のスキャン)と、正常な通信・BitTorrent 型の通信で、出る / 出ないを確かめる。"""

from __future__ import annotations

import random

from detect_builders import Sink, ctx, flow, probe

from netsentinel.core.models import Severity
from netsentinel.detect.config import PortScanConfig
from netsentinel.detect.portscan import PortScanDetector, is_probe

ATT, VICTIM = "203.0.113.9", "10.0.0.5"


def det(**over) -> tuple[PortScanDetector, Sink]:
    sink = Sink()
    return PortScanDetector(PortScanConfig(**over), sink, ctx()), sink


def test_vertical_scan_fires_exactly_at_the_threshold_and_not_before() -> None:
    d, sink = det(min_ports=15)
    for i in range(14):
        d.on_flow(probe(ATT, VICTIM, 1000 + i, i * 0.1))
    assert sink.alerts == []
    d.on_flow(probe(ATT, VICTIM, 2000, 1.5))
    assert len(sink.alerts) == 1
    a = sink.alerts[0]
    assert (a.detector, a.kind, a.src, a.dst, a.severity) == ("port_scan", "vertical", ATT, VICTIM, Severity.MEDIUM)
    assert a.details["ports"] == 15 and a.details["threshold"] == 15 and a.details["direction"] == "inbound" and a.details["sample_ports"][0] == 1000
    assert "ポートスキャン" in a.message and ATT in a.message


def test_scan_gets_more_severe_at_four_times_the_threshold() -> None:
    d, sink = det(min_ports=15, min_hosts=1000)
    for i in range(60):
        d.on_flow(probe(ATT, VICTIM, 1000 + i, i * 0.1))
    assert [(a.details["ports"], a.severity) for a in sink.alerts] == [(15, Severity.MEDIUM), (30, Severity.MEDIUM), (45, Severity.MEDIUM), (60, Severity.HIGH)]


def test_the_same_port_again_does_not_count_twice() -> None:
    d, sink = det(min_ports=15)
    for i in range(100):
        d.on_flow(probe(ATT, VICTIM, 1000 + i % 14, i * 0.1))  # 14 種類のポートを何度も
    assert sink.alerts == []


def test_horizontal_scan_one_port_many_hosts() -> None:
    d, sink = det(min_hosts=15)
    for i in range(15):
        d.on_flow(probe(ATT, f"10.0.1.{i + 1}", 22, i * 0.1))
    assert sink.kinds() == ["horizontal"]
    a = sink.alerts[0]
    assert a.dst == "" and a.details["port"] == 22 and a.details["hosts"] == 15 and len(a.details["sample_hosts"]) == 5


def test_bittorrent_like_random_hosts_and_random_ports_is_not_a_scan() -> None:
    d, sink = det()
    rnd = random.Random(1)
    for i in range(3000):
        d.on_flow(probe("10.0.0.5", f"198.51.{rnd.randrange(256)}.{rnd.randrange(1, 255)}", rnd.randrange(1024, 65535), i * 0.02))
    assert sink.alerts == []


def test_only_probes_count_normal_flows_do_not() -> None:
    normal = flow(ATT, VICTIM, c2s_payload=500, c2s_packets=6, s2c_payload=900, start=0)
    assert not is_probe(normal)
    d, sink = det(min_ports=3, min_hosts=3)
    for i in range(50):
        d.on_flow(flow(ATT, VICTIM, dport=2000 + i, start=i * 0.1, c2s_payload=300, s2c_payload=800, c2s_packets=8, s2c_packets=8))  # データあり
    for i in range(50):
        d.on_flow(flow(ATT, VICTIM, dport=3000 + i, start=i * 0.1, c2s_packets=20, s2c_packets=20))  # パケットが多い(= 探りではない)
    assert sink.alerts == []


def test_probe_definition_covers_scan_styles_and_excludes_everything_else() -> None:
    assert is_probe(flow(answered=False, c2s_packets=1))  # 応答なし(フィルタされたポート)
    assert is_probe(flow(rst=1, c2s_packets=1, s2c_packets=1))  # RST で断られた(閉じたポート)
    assert is_probe(flow(c2s_packets=3, s2c_packets=2, rst=1))  # 半開 / 接続スキャン(ハンドシェイク後すぐ切断)
    assert not is_probe(flow(proto=17, answered=False))  # UDP は対象外
    assert not is_probe(flow(midstream=True, answered=False))  # 途中から見たもの(client が推定)
    assert not is_probe(flow(c2s_payload=1))
    assert not is_probe(flow(s2c_payload=1))
    assert is_probe(flow(c2s_packets=5, s2c_packets=5)) and not is_probe(flow(c2s_packets=6, s2c_packets=5))  # 合計 10 まで


def test_window_old_probes_expire() -> None:
    d, sink = det(min_ports=15, window_s=60)
    for i in range(14):
        d.on_flow(probe(ATT, VICTIM, 1000 + i, i))
    d.on_flow(probe(ATT, VICTIM, 3000, 100))  # 前の探りは 60 秒より古い
    assert sink.alerts == []
    for i in range(14):
        d.on_flow(probe(ATT, VICTIM, 4000 + i, 101 + i))
    assert len(sink.alerts) == 1  # 3000 + 4000〜4013 の 15 個


def test_window_boundary() -> None:
    d, sink = det(min_ports=3, window_s=10)
    d.on_flow(probe(ATT, VICTIM, 1, 0))
    d.on_flow(probe(ATT, VICTIM, 2, 5))
    d.on_flow(probe(ATT, VICTIM, 3, 10))  # 先頭(0 秒)とちょうど 10 秒差: 窓の中
    assert len(sink.alerts) == 1
    d2, sink2 = det(min_ports=3, window_s=10)
    d2.on_flow(probe(ATT, VICTIM, 1, 0))
    d2.on_flow(probe(ATT, VICTIM, 2, 5))
    d2.on_flow(probe(ATT, VICTIM, 3, 10.001))
    assert sink2.alerts == []  # 外


def test_ignore_ports_are_not_counted() -> None:
    d, sink = det(min_ports=3, ignore_ports=(25, 26, 27))
    for p in (25, 26, 27, 28, 29):
        d.on_flow(probe(ATT, VICTIM, p, 0))
    assert sink.alerts == []
    d.on_flow(probe(ATT, VICTIM, 30, 0))
    assert len(sink.alerts) == 1


def test_internal_source_is_labelled_internal() -> None:
    d, sink = det(min_ports=3)
    for p in (1, 2, 3):
        d.on_flow(probe("10.0.0.77", VICTIM, p, 0))
    a = sink.alerts[0]
    assert a.details["direction"] == "internal" and "内部" in a.message


def test_ipv6_scan() -> None:
    d, sink = det(min_ports=3)
    for p in (1, 2, 3):
        d.on_flow(probe("2001:db8::bad", "2001:db8::1", p, 0))
    assert sink.alerts[0].src == "2001:db8::bad" and sink.alerts[0].dst == "2001:db8::1"


def test_state_is_bounded_even_when_the_source_is_spoofed() -> None:
    d, _ = det(max_sources=100)
    for i in range(5000):
        d.on_flow(probe(f"198.51.{i // 250}.{i % 250 + 1}", VICTIM, 80, i * 0.001))
    assert d.tracked() == 100


def test_per_source_events_are_bounded_and_counters_stay_consistent() -> None:
    d, sink = det(min_ports=15, min_hosts=15, max_events_per_source=40)
    for i in range(500):
        d.on_flow(probe(ATT, VICTIM, 1000 + i, i * 0.01))
    st = d._src[bytes(map(int, ATT.split(".")))]  # noqa: SLF001
    assert len(st.events) <= 40
    assert sum(len(p) for p in st.by_dst.values()) == len({(e[1], e[2]) for e in st.events})  # 集計が、残っている出来事と一致している
    assert sum(sum(p.values()) for p in st.by_dst.values()) == len(st.events)
    assert sink.alerts  # 上限があっても、検知はできる


def test_tick_forgets_quiet_sources() -> None:
    d, _ = det(window_s=60)
    for i in range(10):
        d.on_flow(probe(f"198.51.100.{i + 1}", VICTIM, 80, 0))
    assert d.tracked() == 10
    d.tick(30 * 10**9)
    assert d.tracked() == 10
    d.tick(61 * 10**9)
    assert d.tracked() == 0


def test_retries_to_one_dead_service_are_not_a_scan() -> None:
    d, sink = det()
    for i in range(500):
        d.on_flow(probe("10.0.0.5", "198.51.100.1", 443, i * 0.5))  # 同じ相手・同じポートに、再接続し続ける
    assert sink.alerts == []


def test_scan_alerts_are_grouped_per_source_by_the_engine_not_per_victim() -> None:
    from detect_builders import engine_with

    eng, sink = engine_with(lambda emit, c: PortScanDetector(PortScanConfig(min_ports=3), emit, c))
    for host in range(1, 6):
        for p in (1, 2, 3):
            eng.on_flow(probe(ATT, f"10.0.0.{host}", p, host))
    assert len(sink.alerts) == 1 and eng.stats().suppressed_cooldown == 4
