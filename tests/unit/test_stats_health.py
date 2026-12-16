"""HealthMonitor: 「監視が信頼できるか」の判定ルール。時間は呼び出し側が渡すので、仮の時計で決定的に試せる。"""

from __future__ import annotations

import pytest

from netsentinel.core.models import HealthLevel
from netsentinel.stats import HealthConfig, HealthMonitor, HealthSample

NS = 1_000_000_000
OK, WARN, CRIT = HealthLevel.OK, HealthLevel.WARN, HealthLevel.CRITICAL


def codes(report) -> set[str]:
    return {i.code for i in report.issues}


def steady(m: HealthMonitor, t0: int = 0, seconds: int = 10, frames_per_s: int = 1000, **kw) -> HealthSample:
    """毎秒フレームが届いている正常な状態を作って、最後のサンプルを返す。"""
    s = HealthSample(**kw)
    for i in range(seconds + 1):
        s = HealthSample(frames_received=frames_per_s * i, **kw)
        assert m.evaluate(s, (t0 + i) * NS).level == OK
    return s


def test_healthy_is_ok_with_no_issues() -> None:
    m = HealthMonitor()
    r = m.evaluate(HealthSample(frames_received=500, flows_active=10, flows_max=100000), 0)
    assert r.level == OK and r.issues == () and r.recent_drops == 0 and r.drop_ratio == 0.0


def test_old_cumulative_drops_do_not_alarm_on_first_sample() -> None:
    """agent が何日も動いていて、累計の取りこぼしがある。接続した瞬間に警告を出してはいけない(増えていないので)。"""
    m = HealthMonitor()
    r = m.evaluate(HealthSample(frames_received=10, kernel_drops=5000, agent_drops=3), 0)
    assert r.level == OK and r.recent_drops == 0 and r.total_drops == 5003  # 合計は別に見せる


def test_new_drops_warn_then_critical_by_ratio() -> None:
    m = HealthMonitor(HealthConfig(window_s=30))
    s0 = steady(m, seconds=5, frames_per_s=1000)  # 5000 フレーム
    r = m.evaluate(HealthSample(frames_received=s0.frames_received + 1000, kernel_drops=5), 6 * NS)  # 5 / 1005 + (…)
    assert r.level == WARN and codes(r) == {"drops"} and r.recent_drops == 5
    assert r.drop_ratio == pytest.approx(5 / (5 + 6000))
    r = m.evaluate(HealthSample(frames_received=s0.frames_received + 1500, kernel_drops=500, agent_drops=100), 7 * NS)
    assert r.level == CRIT and r.recent_drops == 600 and r.drop_ratio == pytest.approx(600 / (600 + 6500))


def test_all_three_drop_stages_are_summed() -> None:
    m = HealthMonitor()
    m.evaluate(HealthSample(frames_received=0), 0)
    r = m.evaluate(HealthSample(frames_received=100, kernel_drops=1, agent_drops=2, queue_drops=4), 1 * NS)
    assert r.recent_drops == 7 and r.total_drops == 7


def test_drop_ratio_threshold_boundary_is_inclusive_for_critical() -> None:
    cfg = HealthConfig(drop_warn_ratio=0.0, drop_critical_ratio=0.01)
    m = HealthMonitor(cfg)
    m.evaluate(HealthSample(), 0)
    r = m.evaluate(HealthSample(frames_received=99, kernel_drops=1), 1 * NS)  # ちょうど 1%
    assert r.level == CRIT
    m = HealthMonitor(cfg)
    m.evaluate(HealthSample(), 0)
    assert m.evaluate(HealthSample(frames_received=100, kernel_drops=1), 1 * NS).level == WARN  # 0.99%


def test_warn_ratio_can_ignore_tiny_loss() -> None:
    m = HealthMonitor(HealthConfig(drop_warn_ratio=0.001, drop_critical_ratio=0.05))
    m.evaluate(HealthSample(), 0)
    assert m.evaluate(HealthSample(frames_received=100_000, kernel_drops=1), NS).level == OK  # 0.001% は許容
    assert m.evaluate(HealthSample(frames_received=100_000, kernel_drops=500), 2 * NS).level == WARN


def test_drops_age_out_of_the_window_and_the_alarm_clears() -> None:
    m = HealthMonitor(HealthConfig(window_s=10, silence_s=0))
    m.evaluate(HealthSample(frames_received=0), 0)
    assert m.evaluate(HealthSample(frames_received=1000, kernel_drops=10), 1 * NS).level == WARN
    for i in range(2, 9):
        assert m.evaluate(HealthSample(frames_received=1000 * i, kernel_drops=10), i * NS).level == WARN  # 窓の中は出し続ける(ちらつかない)
    cleared = None
    for i in range(9, 20):
        cleared = m.evaluate(HealthSample(frames_received=1000 * i, kernel_drops=10), i * NS)
    assert cleared.level == OK and cleared.recent_drops == 0 and cleared.total_drops == 10


def test_lost_batches_internal_errors_and_disabled_components_are_critical() -> None:
    m = HealthMonitor()
    m.evaluate(HealthSample(frames_received=1), 0)
    r = m.evaluate(HealthSample(frames_received=2, lost_batches=1), NS)
    assert r.level == CRIT and "lost_batches" in codes(r)
    r = HealthMonitor().evaluate(HealthSample(frames_received=1, internal_errors=1), 0)
    assert r.level == CRIT and codes(r) == {"internal_errors"}  # 累計 0 より大きければ、いつでも不具合として出す
    r = HealthMonitor().evaluate(HealthSample(frames_received=1, disabled_components=("FlowTable", "PcapSink")), 0)
    assert r.level == CRIT and "FlowTable" in r.issues[0].message and "PcapSink" in r.issues[0].message


def test_component_errors_warn_while_recent() -> None:
    m = HealthMonitor(HealthConfig(window_s=5, silence_s=0))
    m.evaluate(HealthSample(frames_received=1), 0)
    r = m.evaluate(HealthSample(frames_received=2, component_errors=3), NS)
    assert r.level == WARN and codes(r) == {"component_errors"}
    for i in range(2, 12):
        r = m.evaluate(HealthSample(frames_received=1 + i, component_errors=3), i * NS)
    assert r.level == OK


def test_flow_table_pressure_and_evictions() -> None:
    m = HealthMonitor()
    r = m.evaluate(HealthSample(frames_received=1, flows_active=89_999, flows_max=100_000), 0)
    assert r.level == OK
    r = m.evaluate(HealthSample(frames_received=2, flows_active=90_000, flows_max=100_000), NS)
    assert r.level == WARN and codes(r) == {"flow_table_full"}
    r = m.evaluate(HealthSample(frames_received=3, flows_active=10, flows_max=100_000, flows_evicted=7), 2 * NS)
    assert r.level == WARN and codes(r) == {"flow_evictions"}
    assert HealthMonitor().evaluate(HealthSample(frames_received=1, flows_active=5, flows_max=0), 0).level == OK  # フロー表なし


def test_late_packets_warn() -> None:
    m = HealthMonitor()
    m.evaluate(HealthSample(frames_received=1), 0)
    r = m.evaluate(HealthSample(frames_received=2, late_dropped=4), NS)
    assert r.level == WARN and codes(r) == {"late_packets"}


def test_capture_down_is_critical_and_suppresses_the_silence_warning() -> None:
    m = HealthMonitor(HealthConfig(silence_s=5))
    m.evaluate(HealthSample(frames_received=1), 0)
    r = m.evaluate(HealthSample(frames_received=1, capture_alive=False), 100 * NS)
    assert r.level == CRIT and codes(r) == {"capture_down"}  # 止まっているのは「静かだから」ではない


def test_silence_warns_only_after_threshold_and_resets_when_frames_arrive() -> None:
    m = HealthMonitor(HealthConfig(silence_s=30, window_s=10))
    m.evaluate(HealthSample(frames_received=100), 0)
    assert m.evaluate(HealthSample(frames_received=100), 29 * NS).level == OK
    r = m.evaluate(HealthSample(frames_received=100), 30 * NS)
    assert r.level == WARN and codes(r) == {"silent"}
    assert m.evaluate(HealthSample(frames_received=101), 31 * NS).level == OK
    assert m.evaluate(HealthSample(frames_received=101), 60 * NS).level == OK  # 最後に届いた 31 秒から数え直す: 60 秒はまだ 29 秒
    assert m.evaluate(HealthSample(frames_received=101), 61 * NS).level == WARN  # ちょうど 30 秒で WARN


def test_silence_disabled_by_zero() -> None:
    m = HealthMonitor(HealthConfig(silence_s=0))
    m.evaluate(HealthSample(frames_received=1), 0)
    assert m.evaluate(HealthSample(frames_received=1), 10_000 * NS).level == OK


def test_worst_level_wins_and_all_issues_are_listed() -> None:
    m = HealthMonitor()
    m.evaluate(HealthSample(frames_received=0), 0)
    r = m.evaluate(HealthSample(frames_received=10, kernel_drops=1, internal_errors=2, component_errors=1), NS)
    assert r.level == CRIT and codes(r) == {"drops", "internal_errors", "component_errors"}


def test_report_to_dict() -> None:
    import json

    m = HealthMonitor()
    m.evaluate(HealthSample(), 0)
    d = m.evaluate(HealthSample(frames_received=9, kernel_drops=1), NS).to_dict()
    json.dumps(d)
    assert d["level"] in ("WARN", "CRITICAL") and d["issues"][0]["code"] == "drops" and d["recent_drops"] == 1


@pytest.mark.parametrize("kw", [{"window_s": 0}, {"drop_warn_ratio": 0.5, "drop_critical_ratio": 0.1}, {"drop_critical_ratio": 1.5},
                                {"flow_table_warn_fraction": 0}, {"silence_s": -1}])
def test_config_validation(kw) -> None:
    with pytest.raises(ValueError):
        HealthConfig(**kw)


def test_first_evaluation_at_a_late_clock_is_not_silent() -> None:
    """時計が大きな値から始まっても(壁時計)、最初の評価で「静か」と言ってはいけない。"""
    m = HealthMonitor(HealthConfig(silence_s=30))
    assert m.evaluate(HealthSample(frames_received=0), 1_700_000_000 * NS).level == OK  # 起動時点では 0 フレーム(まだ何も来ていない)


def test_warn_ratio_boundary_is_exclusive() -> None:
    m = HealthMonitor(HealthConfig(drop_warn_ratio=0.01, drop_critical_ratio=0.5))
    m.evaluate(HealthSample(), 0)
    assert m.evaluate(HealthSample(frames_received=99, kernel_drops=1), NS).level == OK     # ちょうど 1%: 超えていない
    m = HealthMonitor(HealthConfig(drop_warn_ratio=0.01, drop_critical_ratio=0.5))
    m.evaluate(HealthSample(), 0)
    assert m.evaluate(HealthSample(frames_received=98, kernel_drops=2), NS).level == WARN   # 約 2%


def test_alarm_clears_exactly_when_the_event_leaves_the_window() -> None:
    m = HealthMonitor(HealthConfig(window_s=10, silence_s=0))
    m.evaluate(HealthSample(frames_received=0), 0)
    assert m.evaluate(HealthSample(frames_received=1000, kernel_drops=10), 1 * NS).level == WARN  # 0 → 1 秒の間に起きた
    assert m.evaluate(HealthSample(frames_received=2000, kernel_drops=10), 10 * NS).level == WARN  # 窓 [0, 10] に 0 秒の基準がある
    assert m.evaluate(HealthSample(frames_received=3000, kernel_drops=10), 11 * NS).level == OK    # 窓 [1, 11]: 起きたのは窓より前


def test_a_single_event_is_enough_for_each_warning() -> None:
    m = HealthMonitor()
    m.evaluate(HealthSample(frames_received=1), 0)
    assert codes(m.evaluate(HealthSample(frames_received=2, flows_evicted=1), NS)) == {"flow_evictions"}
    m = HealthMonitor()
    m.evaluate(HealthSample(frames_received=1), 0)
    assert codes(m.evaluate(HealthSample(frames_received=2, late_dropped=1), NS)) == {"late_packets"}
    m = HealthMonitor()
    m.evaluate(HealthSample(frames_received=1), 0)
    assert codes(m.evaluate(HealthSample(frames_received=2, lost_batches=1), NS)) == {"lost_batches"}


def test_truncated_input_warns_only_on_new_blind_inputs_and_clears() -> None:
    """snaplen が小さくて検知器が読めなかった入力(blind)は、増えている間だけ警告になる。昔の累計では警告しない。"""
    m = HealthMonitor(HealthConfig(window_s=10))
    base = m.evaluate(HealthSample(frames_received=100, blind_inputs=500), 0)
    assert base.level == OK and "truncated_input" not in codes(base)
    r = m.evaluate(HealthSample(frames_received=200, blind_inputs=520), 1 * NS)
    assert r.level == WARN and "truncated_input" in codes(r)
    issue = next(i for i in r.issues if i.code == "truncated_input")
    assert "20" in issue.message and "2048" in issue.message
    later = m.evaluate(HealthSample(frames_received=300, blind_inputs=520), 30 * NS)
    assert "truncated_input" not in codes(later)
