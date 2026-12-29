"""fanout の検知しきい値と、集計の上限の関係の回帰テスト。

不具合: 相手の数は 10 秒の区間ごとに 256 台(`aggregate.max_distinct`)で数え止めていたので、しきい値(既定 300 台)を超える接続が 1 つの区間に
集中すると、何万台でも検知できなかった。しきい値を大きくした設定では、分散していても届かないことがあった。

ここでは、本番と同じ `DetectionEngine`(設定から検知器と集計を組み立てる)にパケットを入れて確かめる。
"""

from __future__ import annotations

import ipaddress
import logging

import pytest
from detect_builders import syn

from netsentinel.core.models import Alert, Severity
from netsentinel.detect import (
    AggregateConfig,
    BaselineConfig,
    DetectConfig,
    DetectionEngine,
    FanoutConfig,
    HistoryConfig,
)

NS = 1_000_000_000
FAMILIES = (4, 6)


def host(family: int, n: int = 5) -> str:
    return f"10.0.0.{n}" if family == 4 else f"fd00::{n:x}"


def peer(family: int, i: int) -> str:
    base = "198.18.0.0" if family == 4 else "2001:db8:eeee::"
    return str(ipaddress.ip_address(base) + i + 1)


def config(fanout: FanoutConfig | None = None, aggregate: AggregateConfig | None = None) -> DetectConfig:
    return DetectConfig(fanout=fanout or FanoutConfig(), aggregate=aggregate or AggregateConfig(), history=HistoryConfig(enabled=False),
                        baseline=BaselineConfig(enabled=False))


def burst(family: int, count: int, *, start: float = 100.0, spread: float = 1.0, src: int = 5, first: int = 0, repeat: int = 1) -> list:
    """1 台(src)が、count 台の違う相手へ、spread 秒かけて SYN を送る。repeat: 同じ相手へ何回ずつ送るか。"""
    total = count * repeat
    return [syn(start + k * spread / max(total, 1), host(family, src), peer(family, first + k % count), sport=20000 + k % 40000) for k in range(total)]


class Run:
    def __init__(self, cfg: DetectConfig) -> None:
        self.alerts: list[Alert] = []
        self.engine = DetectionEngine(cfg, on_alert=[self.alerts.append])

    def feed(self, packets: list, batch: int = 1) -> Run:
        for i in range(0, len(packets), batch):
            chunk = packets[i:i + batch]
            self.engine.on_packets([None] * len(chunk), chunk)
        return self

    def fanout(self, src: str | None = None) -> list[Alert]:
        return [a for a in self.alerts if a.detector == "fanout" and (src is None or a.src == src)]


def detect(packets: list, cfg: DetectConfig | None = None, batch: int = 1) -> list[Alert]:
    r = Run(cfg or config()).feed(packets, batch)
    r.engine.close()
    return r.fanout()


# ---------------------------------------------------------------- しきい値の前後
@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize(("count", "expected"), [(255, False), (256, False), (257, False), (299, False), (300, True), (301, True), (600, True)])
def test_a_burst_inside_one_slot_is_judged_exactly_at_the_threshold(family: int, count: int, expected: bool) -> None:
    alerts = detect(burst(family, count))
    assert bool(alerts) is expected
    if expected:
        assert alerts[-1].details["observed"] == count and alerts[-1].details["threshold"] == 300


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("batch", [1, 64, 100_000], ids=["1件ずつ", "64件ずつ", "まとめて"])
@pytest.mark.parametrize(("start", "spread"), [(100.0, 0.05), (100.0, 9.9), (109.5, 1.0), (105.0, 9.0), (100.0, 25.0), (100.0, 49.0)])
def test_concentrated_and_spread_contacts_are_both_detected(family: int, batch: int, start: float, spread: float) -> None:
    """10 秒以内への集中(区間の中・区間をまたぐ)も、複数の区間への分散も。"""
    assert detect(burst(family, 400, start=start, spread=spread), batch=batch)


@pytest.mark.parametrize("family", FAMILIES)
def test_slow_contacts_over_many_windows_stay_quiet(family: int) -> None:
    assert detect(burst(family, 900, spread=600.0)) == []  # 60 秒あたり約 90 台


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("spread", [1.0, 45.0], ids=["同じ区間", "複数の区間"])
def test_repeated_connections_to_the_same_peer_count_once(family: int, spread: float) -> None:
    assert detect(burst(family, 299, spread=spread, repeat=5)) == []
    alerts = detect(burst(family, 300, spread=spread, repeat=5))
    assert alerts and alerts[-1].details["observed"] == 300


def test_ipv4_and_ipv6_give_the_same_alerts() -> None:
    def shape(family: int) -> list:
        return [(a.kind, a.severity, a.confidence, a.details["observed"], a.ts_ns) for a in detect(burst(family, 1000, spread=7.0))]

    assert shape(4) and shape(4) == shape(6)


# ---------------------------------------------------------------- しきい値を変えても、上限が邪魔をしない
@pytest.mark.parametrize("threshold", [2, 50, 256, 257, 300, 1000, 2000, 10_000])
def test_any_configured_threshold_is_reachable_in_one_slot(threshold: int) -> None:
    cfg = config(FanoutConfig(min_peers=threshold))
    assert detect(burst(4, threshold - 1), cfg) == []
    alerts = detect(burst(4, threshold), cfg)
    assert alerts and alerts[-1].details["observed"] == threshold


def test_a_small_max_distinct_does_not_hide_fanout() -> None:
    cfg = config(aggregate=AggregateConfig(max_distinct=10))
    assert detect(burst(4, 300), cfg)


def test_a_large_burst_is_still_rated_high() -> None:
    """重大度 HIGH はしきい値の 3 倍。1 つの区間に集中しても、そこまでは数える。"""
    assert detect(burst(4, 300))[-1].severity is Severity.MEDIUM
    assert detect(burst(4, 900))[-1].severity is Severity.HIGH


@pytest.mark.parametrize(("fanout", "aggregate", "word"), [
    (FanoutConfig(min_peers=300), AggregateConfig(max_set_entries=599), "max_set_entries"),
    (FanoutConfig(min_peers=25_001), AggregateConfig(), "max_set_entries"),
    (FanoutConfig(window_s=601.0), AggregateConfig(), "window_s"),
])
def test_settings_that_could_never_detect_are_rejected(fanout: FanoutConfig, aggregate: AggregateConfig, word: str) -> None:
    with pytest.raises(ValueError, match=word):
        DetectConfig(fanout=fanout, aggregate=aggregate)


def test_a_disabled_fanout_does_not_constrain_the_limits() -> None:
    DetectConfig(fanout=FanoutConfig(enabled=False, min_peers=10**9, window_s=10**6), aggregate=AggregateConfig(max_set_entries=10))


# ---------------------------------------------------------------- 静かになったあとでも見落とさない
@pytest.mark.parametrize("family", FAMILIES)
def test_a_burst_followed_by_a_long_silence_is_not_lost(family: int) -> None:
    """評価の間隔(5 秒)より短い集中のあと、次のパケットが窓より後に来る(録画の再生・静かな網)。"""
    r = Run(config())
    r.feed([syn(99.0, host(family, 9), peer(family, 0))])
    r.feed(burst(family, 400, spread=0.5))
    r.feed([syn(400.0, host(family, 9), peer(family, 1))])
    assert r.fanout(host(family))


def test_the_periodic_tick_finds_a_burst_when_no_more_packets_arrive() -> None:
    r = Run(config())
    r.feed([syn(99.0, host(4, 9), peer(4, 0))])
    r.feed(burst(4, 400, spread=0.5))
    for second in range(101, 111):
        r.engine.tick(second * NS)
    assert r.fanout(host(4))  # close() を待たない


# ---------------------------------------------------------------- メモリの上限
def test_one_long_scanner_cannot_fill_the_budget_and_blind_other_hosts() -> None:
    cfg = config()
    r = Run(cfg)
    for slot in range(60):  # 10 分のあいだ、10 秒ごとに 1,200 台の新しい相手
        r.feed(burst(4, 1200, start=100.0 + slot * 10, spread=9.0, first=slot * 1200), batch=64)
        assert r.engine.features.entries() <= cfg.aggregate.max_set_entries
    r.feed(burst(4, 300, start=699.0, spread=0.5, src=6, first=200_000))
    r.engine.close()
    assert r.fanout(host(4, 6))


def test_old_entries_from_many_hosts_are_released_for_new_activity() -> None:
    cfg = config(aggregate=AggregateConfig(max_set_entries=5000))
    r = Run(cfg)
    for n in range(10, 40):  # 30 台 × 200 台(どれもしきい値より下)で、枠を使い切る
        r.feed(burst(4, 200, start=100.0 + (n - 10) * 0.1, spread=0.1, src=n, first=n * 1000), batch=64)
    assert r.engine.features.entries() == 5000
    r.feed(burst(4, 300, start=200.0, src=6, first=100_000))
    r.engine.close()
    assert r.fanout(host(4, 6)) and r.engine.features.entries() <= 5000


def test_releasing_old_entries_keeps_the_totals_consistent() -> None:
    cfg = config(aggregate=AggregateConfig(max_set_entries=1000))
    r = Run(cfg)
    for k in range(80):  # 窓(600 秒)を超えて流し、解放した区間が窓の外に出るまで
        r.feed(burst(4, 400, start=100.0 + k * 10, first=k * 400), batch=64)
    features = r.engine.features
    r.feed([syn(5000.0, host(4, 9), peer(4, 0))])  # すべて窓の外へ
    assert features.entries() == 2 and features.upper_bounds(ipaddress.ip_address(host(4, 9)).packed)[2] == 1


def test_a_truly_full_budget_is_bounded_and_reported_once() -> None:
    messages: list[str] = []
    handler = logging.Handler()
    handler.emit = lambda record: messages.append(record.getMessage())  # type: ignore[method-assign]
    logger = logging.getLogger("netsentinel.detect")  # ほかの試験が propagate を変えていても、直接受け取る
    old_level, old_disabled = logger.level, logger.disabled
    logger.setLevel(logging.WARNING)
    logger.disabled = False
    logger.addHandler(handler)
    try:
        r = Run(config(aggregate=AggregateConfig(max_set_entries=2000)))
        for n in range(10, 40):  # 1 つの区間に、枠を超える量
            r.feed(burst(4, 299, start=100.0 + (n - 10) * 0.3, spread=0.3, src=n, first=n * 1000), batch=64)
        r.engine.close()
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
        logger.disabled = old_disabled
    assert r.engine.features.entries() <= 2000
    assert len([m for m in messages if "max_set_entries" in m]) == 1
