"""相関(incident)・危険度順・誤検知の規則(Step 22)。相関と危険度順は読み取りだけ(入力の Alert を変えない・検知器を呼ばない)。"""

from __future__ import annotations

import random
import pytest
from detect_builders import Sink

from netsentinel.core.models import Alert, Confidence, Severity, Suppression
from netsentinel.detect import CorrelateConfig, DetectConfig, DetectionEngine
from netsentinel.detect.correlate import MAX_ALERTS_PER_INCIDENT, correlate, home_set, host_of, stage_of
from netsentinel.detect.risk import CONFIDENCE_FACTOR, SEVERITY_WEIGHT, rank_hosts

NS = 1_000_000_000
T0 = 1_700_000_000 * NS
HOME = home_set()


def al(t: float, det="beacon", kind="tcp", sev=Severity.MEDIUM, src="10.0.0.5", dst="198.51.100.7", conf=Confidence.MEDIUM, **kw) -> Alert:
    return Alert(T0 + int(t * NS), det, kind, sev, src, dst, kw.pop("message", f"{det}/{kind}"), {}, confidence=conf, **kw)


# ---------------------------------------------------------------- ホストの決め方
def test_host_is_the_internal_side() -> None:
    assert host_of(al(0), HOME) == ("10.0.0.5", "198.51.100.7")
    assert host_of(al(0, src="203.0.113.9", dst="10.0.0.2"), HOME) == ("10.0.0.2", "203.0.113.9")  # 外部からの探索 → 探された内部ホスト
    assert host_of(al(0, src="10.0.0.5", dst="10.0.0.9"), HOME) == ("10.0.0.5", "10.0.0.9")
    assert host_of(al(0, src="203.0.113.9", dst="198.51.100.7"), HOME) == ("203.0.113.9", "198.51.100.7")
    assert host_of(al(0, src="", dst=""), HOME) == ("", "")
    assert host_of(al(0, src="", dst="198.51.100.7"), HOME) == ("198.51.100.7", "")


def test_custom_home_nets() -> None:
    home = home_set(("192.0.2.0/24",))
    assert host_of(al(0, src="198.51.100.7", dst="192.0.2.8"), home)[0] == "192.0.2.8"
    assert host_of(al(0, src="10.0.0.5", dst="192.0.2.8"), home)[0] == "192.0.2.8"  # 10/8 は内部ではなくなる


# ---------------------------------------------------------------- incident
def test_same_host_alerts_become_one_incident_with_ordered_stages() -> None:
    alerts = [al(0, "port_scan", "vertical", Severity.MEDIUM), al(60, "bad_name", "bad_sni", Severity.HIGH, dst="203.0.113.1"),
              al(300, "beacon", "tcp"), al(310, "beacon", "tcp", dst="203.0.113.2"), al(900, "volume", "spike")]
    [inc] = correlate(alerts, HOME)
    assert inc.host == "10.0.0.5" and inc.count == 5 and inc.max_severity is Severity.HIGH
    assert [s.stage for s in inc.stages] == ["scan", "contact", "control", "exfil"]  # 最初に現れた順
    assert inc.stages[2].count == 2 and inc.stages[2].detectors == ("beacon",)
    assert inc.start_ns == T0 and inc.end_ns == T0 + 900 * NS
    assert [a.ts_ns for a in inc.alerts] == sorted(a.ts_ns for a in alerts)
    assert inc.detectors[0] == "beacon"  # 多い順
    assert inc.id == f"10.0.0.5/{T0}"


def test_gap_longer_than_window_splits_and_max_span_caps() -> None:
    cfg = CorrelateConfig(window_s=100, max_span_s=250)
    incs = correlate([al(0), al(50), al(200), al(400), al(430)], HOME, cfg)
    assert sorted((i.start_ns - T0) // NS for i in incs) == [0, 200, 400]
    # 間隔は window 以内でも、全体が max_span を超えたら分ける
    steady = [al(t) for t in range(0, 600, 60)]
    parts = correlate(steady, HOME, CorrelateConfig(window_s=100, max_span_s=250))
    assert len(parts) == 2 and all((i.end_ns - i.start_ns) <= 250 * NS for i in parts)
    assert sum(i.count for i in parts) == len(steady)


def test_different_hosts_are_separate_and_external_scan_groups_by_victim() -> None:
    alerts = [al(0, src="203.0.113.9", dst="10.0.0.2", det="port_scan"), al(5, src="203.0.113.9", dst="10.0.0.3", det="port_scan"),
              al(6, src="203.0.113.9", dst="10.0.0.2", det="syn_flood"), al(7, src="", dst="")]
    incs = {i.host: i for i in correlate(alerts, HOME)}
    assert set(incs) == {"10.0.0.2", "10.0.0.3"}  # ホストを決められないものは、まとめない
    assert incs["10.0.0.2"].count == 2 and incs["10.0.0.2"].peers == ("203.0.113.9",)
    assert stage_of("syn_flood") == "other" and stage_of("something_new") == "other"


def test_order_is_newest_first_and_input_order_does_not_matter() -> None:
    alerts = [al(0, src="10.0.0.1"), al(5000, src="10.0.0.2"), al(2500, src="10.0.0.3")]
    shuffled = alerts[:]
    random.Random(1).shuffle(shuffled)
    a, b = correlate(alerts, HOME), correlate(shuffled, HOME)
    assert [i.host for i in a] == ["10.0.0.2", "10.0.0.3", "10.0.0.1"] == [i.host for i in b]


def test_bounded_memory_and_counts_stay_exact() -> None:
    many = [al(i * 0.01, dst=f"198.51.100.{i % 250}") for i in range(MAX_ALERTS_PER_INCIDENT + 300)]
    [inc] = correlate(many, HOME, CorrelateConfig(max_alerts=10_000))
    assert inc.count == len(many) and len(inc.alerts) == MAX_ALERTS_PER_INCIDENT and len(inc.peers) <= 8
    assert inc.to_dict(with_alerts=True)["alerts_truncated"] is True
    capped = correlate(many, HOME, CorrelateConfig(max_alerts=50))  # 入力の上限: 新しい方から 50 件
    assert capped[0].count == 50 and capped[0].end_ns == many[-1].ts_ns


def test_correlate_does_not_modify_input_and_is_pure() -> None:
    alerts = [al(0), al(10)]
    snapshot = list(alerts)
    correlate(alerts, HOME)
    rank_hosts(alerts, HOME, T0 + 20 * NS)
    assert alerts == snapshot


# ---------------------------------------------------------------- 危険度順
def test_score_is_severity_times_confidence_with_breakdown() -> None:
    now = T0
    [r] = rank_hosts([al(0, sev=Severity.HIGH, conf=Confidence.HIGH)], HOME, now)
    assert r.score == pytest.approx(SEVERITY_WEIGHT[3] * CONFIDENCE_FACTOR[3])
    [p] = r.parts
    assert (p.detector, p.count, p.kinds, p.capped) == ("beacon", 1, ("tcp",), False) and p.points == p.raw
    assert r.to_dict()["breakdown"][0]["detector"] == "beacon"


def test_decay_halves_each_half_life_and_future_is_not_boosted() -> None:
    cfg = CorrelateConfig(half_life_s=100)
    [fresh] = rank_hosts([al(0)], HOME, T0, cfg)
    [old] = rank_hosts([al(0)], HOME, T0 + 100 * NS, cfg)
    [older] = rank_hosts([al(0)], HOME, T0 + 200 * NS, cfg)
    [future] = rank_hosts([al(0)], HOME, T0 - 500 * NS, cfg)
    assert old.score == pytest.approx(fresh.score / 2) and older.score == pytest.approx(fresh.score / 4)
    assert future.score == pytest.approx(fresh.score)


def test_detector_cap_stops_one_detector_dominating_and_diversity_wins() -> None:
    cfg = CorrelateConfig(detector_cap=10.0)
    noisy = [al(i, "beacon", "tcp", Severity.HIGH, src="10.0.0.1", dst=f"198.51.100.{i}") for i in range(50)]  # 1 種類だけ大量
    mixed = [al(0, "port_scan", "v", Severity.HIGH, src="10.0.0.2"), al(1, "bad_name", "bad_sni", Severity.HIGH, src="10.0.0.2"),
             al(2, "beacon", "tcp", Severity.MEDIUM, src="10.0.0.2")]
    ranked = rank_hosts(noisy + mixed, HOME, T0 + 60 * NS, cfg)
    assert [r.host for r in ranked] == ["10.0.0.2", "10.0.0.1"]
    noisy_part = ranked[1].parts[0]
    assert noisy_part.capped and noisy_part.points == 10.0 and noisy_part.raw > 10 and noisy_part.count == 50
    assert ranked[1].score == 10.0


def test_rank_is_deterministic_and_sorted() -> None:
    alerts = [al(i, "beacon", sev=Severity(1 + i % 3), src=f"10.0.0.{1 + i % 4}") for i in range(30)]
    a = rank_hosts(alerts, HOME, T0 + 100 * NS)
    b = rank_hosts(list(reversed(alerts)), HOME, T0 + 100 * NS)
    assert [r.to_dict() for r in a] == [r.to_dict() for r in b]
    assert [r.score for r in a] == sorted((r.score for r in a), reverse=True)


def test_correlate_config_validation() -> None:
    for kw in ({"window_s": 0}, {"half_life_s": -1}, {"detector_cap": 0}, {"max_alerts": 0}, {"max_alerts": 10_001}, {"window_s": 100, "max_span_s": 50}):
        with pytest.raises(ValueError):
            CorrelateConfig(**kw)
    assert DetectConfig().correlate == CorrelateConfig()


# ---------------------------------------------------------------- エンジンの誤検知の規則
def _engine(sink: Sink) -> DetectionEngine:
    return DetectionEngine(DetectConfig(), on_alert=[sink], detectors=[])


def _emit(engine: DetectionEngine, alert: Alert) -> None:
    engine._emit(alert)  # noqa: SLF001 - 検知器の emit と同じ入口


def test_engine_drops_matching_alerts_and_counts_them() -> None:
    sink = Sink()
    eng = _engine(sink)
    eng.set_suppressions([Suppression(1, T0 - NS, T0 + 1000 * NS, "beacon", src="10.0.0.5", dst="198.51.100.7")])
    _emit(eng, al(1))  # 規則に当てはまる
    _emit(eng, al(2, dst="198.51.100.8"))  # dst が違う → 出る
    _emit(eng, al(3, det="port_scan", kind="v"))  # 検知器が違う → 出る
    assert [(a.detector, a.dst) for a in sink.alerts] == [("beacon", "198.51.100.8"), ("port_scan", "198.51.100.7")]
    st = eng.stats()
    assert st.suppressed_fp == 1 and st.suppression_rules == 1 and st.alerts == 2
    assert st.to_dict()["suppressed_fp"] == 1


def test_expired_rule_does_not_apply_and_removal_restores_alerts() -> None:
    sink = Sink()
    eng = _engine(sink)
    eng.set_suppressions([Suppression(1, T0 - 100 * NS, T0 + 10 * NS, "beacon", src="10.0.0.5")])
    _emit(eng, al(5))  # 期限内 → 出ない
    _emit(eng, al(20))  # 期限のあと → 出る(同期が遅れていても、期限は守られる)
    assert len(sink.alerts) == 1 and sink.alerts[0].ts_ns == T0 + 20 * NS
    eng.set_suppressions([])
    _emit(eng, al(30, dst="198.51.100.99"))
    assert len(sink.alerts) == 2 and eng.stats().suppression_rules == 0


def test_suppressed_alert_does_not_consume_cooldown_and_never_reaches_sinks() -> None:
    """規則で捨てたアラートは、冷却の記録も進めない(規則が外れたら、すぐ普通に出る)。配信先(保存・対応)にも渡らない。"""
    sink = Sink()
    eng = _engine(sink)
    rule = Suppression(1, T0 - NS, T0 + 1000 * NS, "beacon", src="10.0.0.5")
    eng.set_suppressions([rule])
    for t in range(5):
        _emit(eng, al(t))
    assert sink.alerts == []
    eng.set_suppressions([])
    _emit(eng, al(6))
    assert len(sink.alerts) == 1


def test_rules_are_replaced_whole_and_capped() -> None:
    eng = _engine(Sink())
    many = [Suppression(i + 1, T0, T0 + NS * 10, "beacon", subject=f"s{i}") for i in range(1500)]
    eng.set_suppressions(many)
    assert eng.stats().suppression_rules == 1000
