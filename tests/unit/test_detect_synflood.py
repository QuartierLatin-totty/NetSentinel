"""SYN flood の検知: 合成した攻撃(単一の送信元・偽装された多数の送信元)と、正常な通信(ブラウザの一時的な多数接続・サーバへの普通の接続)。"""

from __future__ import annotations

import random

from detect_builders import ACK, FIN, RST, SYN, Sink, ctx, pkt, syn, synack

from netsentinel.core.models import Direction, Severity
from netsentinel.detect.config import SynFloodConfig
from netsentinel.detect.synflood import SynFloodDetector

VICTIM = "10.0.0.5"


def det(loopback=frozenset(), **over):
    sink = Sink()
    return SynFloodDetector(SynFloodConfig(**over), sink, ctx(loopback)), sink


def feed(d, summaries) -> None:
    d.on_packets([None] * len(summaries), summaries)


def flood(sec: int, n: int, src_of, *, dst=VICTIM, dport=443, with_synack=0):
    out = [syn(sec + i / n, src_of(i), dst, sport=1024 + i % 60000, dport=dport) for i in range(n)]
    out += [synack(sec + 0.5 + i / (2 * n), dst, src_of(i)) for i in range(with_synack)]
    return sorted(out, key=lambda s: s.ts_ns)


def test_single_source_flood_fires_after_the_sustain_time() -> None:
    d, sink = det(syn_per_s=200, sustain_s=3)
    for sec in range(1, 4):
        feed(d, flood(sec, 300, lambda i: "203.0.113.9"))
        assert sink.alerts == [] if sec < 3 else True
    feed(d, flood(4, 5, lambda i: "203.0.113.9"))  # 4 秒目に入ると、3 秒目が確定する
    assert len(sink.alerts) == 1
    a = sink.alerts[0]
    assert (a.detector, a.kind, a.src, a.dst) == ("syn_flood", "single_source", "203.0.113.9", VICTIM)
    assert a.details["syn_per_s"] == 300 and a.details["seconds"] == 3 and a.details["sources"] == 1
    assert a.severity == Severity.HIGH  # 応答が 0%
    assert "SYN flood" in a.message


def test_a_one_second_burst_is_not_a_flood() -> None:
    d, sink = det(syn_per_s=200, sustain_s=3)
    feed(d, flood(1, 1000, lambda i: "10.0.0.8"))
    feed(d, flood(2, 5, lambda i: "10.0.0.8"))
    feed(d, flood(10, 5, lambda i: "10.0.0.8"))
    d.close()
    assert sink.alerts == []


def test_a_gap_resets_the_streak() -> None:
    d, sink = det(syn_per_s=100, sustain_s=3)
    for sec in (1, 2, 4, 5):  # 3 秒目が空く
        feed(d, flood(sec, 150, lambda i: "203.0.113.9"))
    d.close()
    assert sink.alerts == []
    for sec in (10, 11, 12):
        feed(d, flood(sec, 150, lambda i: "203.0.113.9"))
    d.close()
    assert len(sink.alerts) == 1


def test_the_rate_threshold_is_inclusive() -> None:
    d, sink = det(syn_per_s=100, sustain_s=1)
    feed(d, flood(1, 99, lambda i: "203.0.113.9"))
    feed(d, flood(2, 100, lambda i: "203.0.113.9"))
    d.close()
    assert len(sink.alerts) == 1 and sink.alerts[0].details["syn_per_s"] == 100


def test_spoofed_distributed_flood_is_high_severity_and_has_no_single_source() -> None:
    rnd = random.Random(2)
    d, sink = det(syn_per_s=200, sustain_s=3, many_sources=50)
    for sec in range(1, 5):
        feed(d, flood(sec, 400, lambda i: f"{rnd.randrange(11, 200)}.{rnd.randrange(256)}.{rnd.randrange(256)}.{rnd.randrange(1, 255)}"))
    d.close()
    a = sink.alerts[0]
    assert a.kind == "distributed" and a.src == "" and a.severity == Severity.HIGH and a.details["sources"] >= 50


def test_a_responding_server_under_a_single_heavy_client_is_only_medium() -> None:
    d, sink = det(syn_per_s=100, sustain_s=2, many_sources=50)
    for sec in range(1, 4):
        feed(d, flood(sec, 150, lambda i: "10.0.0.8", with_synack=150))  # 全部に答えている(負荷試験・大量ダウンロードなど)
    d.close()
    a = sink.alerts[0]
    assert a.severity == Severity.MEDIUM and a.details["response_ratio"] == 1.0 and a.src == "10.0.0.8"


def test_response_ratio_just_below_half_is_high() -> None:
    d, sink = det(syn_per_s=100, sustain_s=1)
    feed(d, flood(1, 100, lambda i: "10.0.0.8", with_synack=49))
    feed(d, flood(2, 100, lambda i: "10.0.0.8", with_synack=50))
    d.close()
    assert [a.severity for a in sink.alerts] == [Severity.HIGH, Severity.MEDIUM]


def test_only_pure_syn_counts_other_flag_combinations_do_not() -> None:
    d, sink = det(syn_per_s=50, sustain_s=1)
    for flags in (SYN | ACK, SYN | FIN, SYN | RST, ACK, FIN, RST, ACK | FIN):
        feed(d, [syn(1 + i / 1000, "203.0.113.9", VICTIM, flags=flags) for i in range(300)])
    feed(d, [syn(3, "203.0.113.9", VICTIM)])
    d.close()
    assert sink.alerts == []


def test_scan_like_traffic_is_left_to_the_port_scan_detector() -> None:
    d, sink = det(syn_per_s=100, sustain_s=1)
    feed(d, [syn(1 + i / 500, "203.0.113.9", VICTIM, dport=1 + i) for i in range(400)])  # 1 台から 400 ポート
    d.close()
    assert sink.alerts == []
    d2, sink2 = det(syn_per_s=100, sustain_s=1)
    feed(d2, [syn(1 + i / 500, f"203.0.113.{i % 5 + 1}", VICTIM, dport=1 + i) for i in range(400)])  # 5 台から: 分散してのスキャンではなく flood とみなす
    d2.close()
    assert len(sink2.alerts) == 1


def test_non_tcp_and_non_syn_traffic_is_ignored() -> None:
    d, sink = det(syn_per_s=10, sustain_s=1)
    feed(d, [pkt(1 + i / 1000, "203.0.113.9", 1000 + i, VICTIM, 53, proto=17, flags=SYN) for i in range(300)])
    d.close()
    assert sink.alerts == []


def test_loopback_duplicates_are_not_counted_twice() -> None:
    lo = frozenset({1})
    d, sink = det(loopback=lo, syn_per_s=100, sustain_s=1)
    # lo では同じパケットが OUT と IN の 2 回見える。100 個の SYN は 200 に数えてはいけない
    batch = []
    for i in range(60):
        batch.append(syn(1 + i / 100, "127.0.0.1", "127.0.0.1", sport=2000 + i, direction=Direction.OUT, ifindex=1))
        batch.append(syn(1 + i / 100, "127.0.0.1", "127.0.0.1", sport=2000 + i, direction=Direction.IN, ifindex=1))
    feed(d, batch)
    d.close()
    assert sink.alerts == []  # 60/秒 < 100(二重に数えると 120 で誤検知になる)
    d2, sink2 = det(loopback=frozenset(), syn_per_s=100, sustain_s=1)
    feed(d2, batch)
    d2.close()
    assert len(sink2.alerts) == 1  # ループバック指定が無ければ、二重に数える(= 指定が効いていることの対照)


def test_tick_closes_the_second_without_waiting_for_the_next_packet() -> None:
    d, sink = det(syn_per_s=100, sustain_s=1)
    feed(d, flood(5, 200, lambda i: "203.0.113.9"))
    assert sink.alerts == []
    d.tick(5 * 10**9 + 500_000_000)  # まだ 5 秒目の途中
    assert sink.alerts == []
    d.tick(6 * 10**9)
    assert len(sink.alerts) == 1


def test_alert_time_is_the_end_of_the_flood_second() -> None:
    d, sink = det(syn_per_s=100, sustain_s=1)
    feed(d, flood(7, 200, lambda i: "203.0.113.9"))
    d.close()
    assert sink.alerts[0].ts_ns == 8 * 10**9 - 1


def test_out_of_order_timestamps_do_not_reopen_past_seconds() -> None:
    d, sink = det(syn_per_s=100, sustain_s=1)
    batch = flood(3, 150, lambda i: "203.0.113.9")
    batch.insert(10, syn(2.5, "203.0.113.9", VICTIM))  # 少し前の時刻のパケットが混ざる
    feed(d, batch)
    d.close()
    assert len(sink.alerts) == 1 and sink.alerts[0].details["syn_per_s"] == 151


def test_target_table_is_bounded_and_overflow_is_counted() -> None:
    d, _ = det(max_targets=50, syn_per_s=10)
    feed(d, [syn(1 + i / 10000, "203.0.113.9", f"10.1.{i // 250}.{i % 250 + 1}") for i in range(1000)])
    assert d.tracked() <= 50 and d.overflow == 950
    d.close()
    assert d.tracked() <= 50


def test_normal_web_browsing_never_alerts() -> None:
    rnd = random.Random(5)
    d, sink = det()
    for sec in range(1, 120):
        n = rnd.randrange(0, 40)  # ページを開くたびに、数十本の接続
        feed(d, [syn(sec + rnd.random() * 0.9, "10.0.0.5", f"198.51.100.{rnd.randrange(1, 30)}", sport=30000 + i) for i in range(n)])
    d.close()
    assert sink.alerts == []


def test_a_busy_but_answered_server_with_many_clients_stays_below_threshold() -> None:
    d, sink = det()  # 既定: 200/秒
    for sec in range(1, 60):
        feed(d, flood(sec, 150, lambda i: f"10.0.1.{i % 200 + 1}", with_synack=150))
    d.close()
    assert sink.alerts == []
