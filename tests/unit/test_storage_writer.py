"""StorageWriter / TrafficPersister / retention(Purger)。仮の時計と、壊れ方を指定できる Repository で確かめる。"""

from __future__ import annotations

import logging
import threading
import time

import pytest
from conftest import wait_for
from storage_helpers import NS, mkcounters, mkflow

from netsentinel.core.errors import StorageError
from netsentinel.core.models import Alert, Counters, FlowQuery, HealthEvent, Severity, TrafficRow
from netsentinel.stats import StatsConfig, TrafficStats
from netsentinel.storage import MemoryRepository
from netsentinel.storage.retention import Purger, PurgeResult, RetentionPolicy, cutoffs, purge
from netsentinel.storage.traffic import TrafficPersister
from netsentinel.storage.writer import AUX_QUEUE_MAX, StorageWriter


class ScriptedRepo(MemoryRepository):
    """呼び出しごとに、指定した失敗を出せるメモリ Repository。"""

    def __init__(self) -> None:
        super().__init__()
        self.retryable_failures = 0  # 次の N 回の書き込みを「待てば直る失敗」にする
        self.poison_flow_ids: set[int] = set()  # このフローを含むバッチは「直らない失敗」
        self.poison_alerts: set[str] = set()  # この message のアラートを含むバッチは「直らない失敗」
        self.calls: list[tuple[str, int]] = []
        self.block = threading.Event()
        self.block.set()

    def _maybe_fail(self) -> None:
        if self.retryable_failures > 0:
            self.retryable_failures -= 1
            raise StorageError("connection lost", retryable=True)

    def insert_flows(self, run_id, records):
        self.block.wait(10)
        self.calls.append(("flows", len(records)))
        self._maybe_fail()
        if any(r.flow_id in self.poison_flow_ids for r in records):
            raise StorageError("bad row", retryable=False)
        return super().insert_flows(run_id, records)

    def add_traffic(self, rows):
        self.calls.append(("traffic", len(rows)))
        self._maybe_fail()
        return super().add_traffic(rows)

    def insert_events(self, run_id, events):
        self.calls.append(("events", len(events)))
        self._maybe_fail()
        return super().insert_events(run_id, events)

    def insert_alerts(self, run_id, alerts):
        self.calls.append(("alerts", len(alerts)))
        self._maybe_fail()
        if any(a.message in self.poison_alerts for a in alerts):
            raise StorageError("bad alert", retryable=False)
        return super().insert_alerts(run_id, alerts)


class FakeClock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def setup():
    repo = ScriptedRepo()
    repo.migrate()
    run = repo.start_run(1)
    clock = FakeClock()
    return repo, run, clock


def writer(repo, run, clock, **kw) -> StorageWriter:
    kw.setdefault("flush_interval_s", 2.0)
    kw.setdefault("batch_size", 10)
    kw.setdefault("queue_max", 100)
    return StorageWriter(repo, run, clock=clock, start=False, **kw)


def stored_ids(repo) -> list[int]:
    return sorted(f.flow_id for f in repo.query_flows(FlowQuery(limit=10_000)))


# ---------------------------------------------------------------- 基本
def test_on_flow_only_queues_and_writes_when_due(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock)
    for i in range(3):
        w.on_flow(mkflow(i))
    assert w.stats().queued == 3 and repo.counts().flows == 0  # 呼び出し側の処理の中では、書かない
    assert w.pump(clock()) == 0  # まだ flush_interval に満たず、batch_size にも満たない
    clock.t += 2.0
    assert w.pump(clock()) == 3 and repo.counts().flows == 3
    s = w.stats()
    assert s.queued == 0 and s.written_flows == 3 and not s.down and s.lost == 0


def test_batch_size_triggers_without_waiting_for_the_interval(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock)
    for i in range(10):
        w.on_flow(mkflow(i))
    assert w.pump(clock()) == 10


def test_batches_are_limited_to_batch_size(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock)
    for i in range(25):
        w.on_flow(mkflow(i))
    assert w.pump(clock()) == 10 and w.pump(clock()) == 10 and w.stats().queued == 5
    assert repo.calls == [("flows", 10), ("flows", 10)]
    clock.t += 5
    assert w.pump(clock()) == 5


def test_all_three_kinds_are_written_in_order_and_with_the_run_id(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock)
    w.on_flow(mkflow(0))
    w.add_traffic(TrafficRow(60, mkcounters()))
    w.add_event(HealthEvent(5, 1, "drops", "m"))
    clock.t += 3
    assert w.pump(clock()) == 3
    assert repo.counts().flows == repo.counts().traffic_minutes == repo.counts().events == 1
    assert repo.query_events()[0].run_id == run
    s = w.stats()
    assert (s.written_flows, s.written_traffic, s.written_events) == (1, 1, 1)


def test_validation() -> None:
    repo = MemoryRepository()
    for kw in (dict(flush_interval_s=0), dict(batch_size=0), dict(queue_max=0), dict(backoff_initial_s=0), dict(backoff_initial_s=5, backoff_max_s=1)):
        with pytest.raises(ValueError):
            StorageWriter(repo, 1, start=False, **kw)


# ---------------------------------------------------------------- キューの上限(DB が遅い・止まっても、メモリを食わない)
def test_queue_overflow_drops_and_counts_without_blocking(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock, queue_max=20)
    for i in range(50):
        w.on_flow(mkflow(i))
    s = w.stats()
    assert s.queued == 20 and s.dropped_flows == 30 and s.lost == 30
    clock.t += 5
    while w.pump(clock()):
        pass
    assert stored_ids(repo) == list(range(1, 21))  # 先に入った 20 件が残る(順序は保たれる)


def test_traffic_and_events_are_not_pushed_out_by_a_flow_flood(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock, queue_max=5)
    for i in range(1000):
        w.on_flow(mkflow(i))
    w.add_traffic(TrafficRow(60, mkcounters()))
    w.add_event(HealthEvent(1, 2, "x", "y"))
    s = w.stats()
    assert s.dropped_traffic == 0 and s.dropped_events == 0 and s.dropped_flows == 995
    assert AUX_QUEUE_MAX >= 1000


def test_aux_queues_are_bounded_too(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock)
    for i in range(AUX_QUEUE_MAX + 7):
        w.add_event(HealthEvent(i, 1, "c", "m"))
    assert w.stats().dropped_events == 7


def test_memory_stays_bounded_while_db_is_down(setup) -> None:
    repo, run, clock = setup
    repo.retryable_failures = 10**9
    w = writer(repo, run, clock, queue_max=50, batch_size=10)
    for round_ in range(30):
        for i in range(40):
            w.on_flow(mkflow(round_ * 40 + i))
        clock.t += 100
        w.pump(clock())
        assert w.stats().queued <= 50
    assert w.stats().down and w.stats().dropped_flows > 0


# ---------------------------------------------------------------- 待てば直る失敗
def test_retryable_failure_keeps_the_batch_and_backs_off_exponentially(setup) -> None:
    repo, run, clock = setup
    repo.retryable_failures = 3
    w = writer(repo, run, clock, backoff_initial_s=1.0, backoff_max_s=4.0)
    for i in range(10):
        w.on_flow(mkflow(i))
    assert w.pump(clock()) == 0 and w.stats().down and w.stats().queued == 10  # 失ってはいない
    assert "connection lost" in w.stats().last_error
    calls = len(repo.calls)
    assert w.pump(clock() + 0.5) == 0 and len(repo.calls) == calls  # backoff 中は試さない
    clock.t += 1.0  # 1 秒後に再試行 → 失敗 → 次は 2 秒
    assert w.pump(clock()) == 0 and len(repo.calls) == calls + 1
    assert w.pump(clock() + 1.9) == 0 and len(repo.calls) == calls + 1
    clock.t += 2.0  # 2 秒後 → 失敗(3 回目)→ 次は 4 秒(上限)
    assert w.pump(clock()) == 0
    assert w.pump(clock() + 3.9) == 0
    clock.t += 4.0
    assert w.pump(clock()) == 10  # 4 回目で成功
    s = w.stats()
    assert not s.down and s.errors == 3 and s.written_flows == 10 and s.lost == 0
    assert stored_ids(repo) == list(range(1, 11))


def test_backoff_resets_after_recovery(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock, backoff_initial_s=1.0, backoff_max_s=60.0)
    repo.retryable_failures = 2
    for i in range(10):
        w.on_flow(mkflow(i))
    w.pump(clock())
    clock.t += 1
    w.pump(clock())
    clock.t += 2
    assert w.pump(clock()) == 10
    repo.retryable_failures = 1
    for i in range(10, 20):
        w.on_flow(mkflow(i))
    w.pump(clock())
    calls = len(repo.calls)
    w.pump(clock() + 0.99)
    assert len(repo.calls) == calls  # 次の待ちは、また 1 秒から(前回の 4 秒ではない)
    clock.t += 1.0
    assert w.pump(clock()) == 10


def test_order_is_preserved_across_retries(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock, batch_size=4, queue_max=100)
    repo.retryable_failures = 1
    for i in range(12):
        w.on_flow(mkflow(i))
    w.pump(clock())  # 失敗(4 件が戻る)
    for i in range(12, 14):
        w.on_flow(mkflow(i))
    clock.t += 10
    while w.pump(clock()):
        clock.t += 10
    assert stored_ids(repo) == list(range(1, 15))
    assert [f.flow_id for f in repo.query_flows(FlowQuery(limit=100))][:2] == [14, 13]


def test_a_failure_of_one_kind_does_not_lose_the_other_kinds(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock)
    w.on_flow(mkflow(0))
    w.add_event(HealthEvent(1, 1, "c", "m"))
    repo.retryable_failures = 1  # 最初の呼び出し(flows)が失敗
    clock.t += 3
    assert w.pump(clock()) == 0
    assert w.stats().queued == 2  # 試さなかった events も、戻っている
    clock.t += 5
    assert w.pump(clock()) == 2 and repo.counts().events == 1 and repo.counts().flows == 1


# ---------------------------------------------------------------- 直らない失敗: 原因の行だけを捨てる
def test_poison_row_is_isolated_by_bisection(setup) -> None:
    repo, run, clock = setup
    repo.poison_flow_ids = {7}
    w = writer(repo, run, clock, batch_size=16)
    for i in range(16):
        w.on_flow(mkflow(i))  # flow_id = 1..16
    clock.t += 5
    assert w.pump(clock()) == 15
    assert stored_ids(repo) == [i for i in range(1, 17) if i != 7]  # 7 以外は、全部保存された
    s = w.stats()
    assert s.rejected == 1 and s.written_flows == 15 and not s.down and s.lost == 1
    assert w.pump(clock()) == 0 and w.stats().queued == 0  # 同じ行を何度も試し続けない


def test_several_poison_rows(setup) -> None:
    repo, run, clock = setup
    repo.poison_flow_ids = {1, 8, 16}
    w = writer(repo, run, clock, batch_size=16)
    for i in range(16):
        w.on_flow(mkflow(i))
    clock.t += 5
    w.pump(clock())
    assert stored_ids(repo) == [i for i in range(1, 17) if i not in (1, 8, 16)] and w.stats().rejected == 3


def test_unexpected_exception_from_repository_does_not_kill_the_writer(setup) -> None:
    repo, run, clock = setup

    def boom(*a, **k):
        raise RuntimeError("driver bug")

    repo.insert_flows = boom  # type: ignore[method-assign]
    w = writer(repo, run, clock)
    w.on_flow(mkflow(0))
    clock.t += 5
    assert w.pump(clock()) == 0
    s = w.stats()
    assert s.rejected == 1 and "driver bug" in s.last_error and s.queued == 0


# ---------------------------------------------------------------- run_id の遅延初期化(起動時に DB が落ちていた)
def test_run_id_is_prepared_lazily_and_retried_while_the_database_is_down(setup) -> None:
    repo, _, clock = setup
    attempts = {"n": 0}

    def prepare() -> int:
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise StorageError("db not reachable at startup", retryable=True)
        return repo.start_run(5)

    w = StorageWriter(repo, None, prepare=prepare, flush_interval_s=2.0, batch_size=10, clock=clock, start=False, backoff_initial_s=1.0)
    for i in range(4):
        w.on_flow(mkflow(i))
    clock.t += 3
    assert w.pump(clock()) == 0 and w.stats().down and w.stats().queued == 4 and attempts["n"] == 1  # 溜めて待つ
    assert w.pump(clock() + 0.5) == 0 and attempts["n"] == 1  # backoff 中は試さない
    clock.t += 1.5
    assert w.pump(clock()) == 0 and attempts["n"] == 2
    clock.t += 3
    assert w.pump(clock()) == 4 and attempts["n"] == 3 and not w.stats().down
    assert repo.counts().flows == 4 and w.pump(clock() + 99) == 0 and attempts["n"] == 3  # 決まったら、もう呼ばない


def test_prepare_is_required_when_run_id_is_unknown() -> None:
    with pytest.raises(ValueError):
        StorageWriter(MemoryRepository(), None, start=False)


# ---------------------------------------------------------------- スレッドと終了
def test_background_thread_writes_and_close_flushes(setup) -> None:
    repo, run, _ = setup
    w = StorageWriter(repo, run, flush_interval_s=0.05, batch_size=1000, queue_max=10_000)
    for i in range(200):
        w.on_flow(mkflow(i))
    assert wait_for(lambda: repo.counts().flows == 200, timeout=5)
    for i in range(200, 230):
        w.on_flow(mkflow(i))
    w.close()
    assert repo.counts().flows == 230 and w.stats().lost == 0
    w.close()  # 2 回目は何もしない


def test_close_flushes_even_before_the_interval(setup) -> None:
    repo, run, _ = setup
    w = StorageWriter(repo, run, flush_interval_s=3600, batch_size=1000)
    w.on_flow(mkflow(0))
    w.close()
    assert repo.counts().flows == 1


def test_close_gives_up_at_the_deadline_and_counts_the_loss(setup, caplog) -> None:
    repo, run, _ = setup
    repo.retryable_failures = 10**9
    w = StorageWriter(repo, run, flush_interval_s=0.05, batch_size=1000)
    for i in range(7):
        w.on_flow(mkflow(i))
    t0 = time.monotonic()
    with caplog.at_level(logging.ERROR):
        w.close(timeout_s=0.3)
    assert 0.25 <= time.monotonic() - t0 < 3
    s = w.stats()
    assert s.lost_on_close == 7 and s.queued == 0 and "7" in caplog.text


def test_items_after_close_are_dropped_and_counted(setup) -> None:
    repo, run, _ = setup
    w = StorageWriter(repo, run)
    w.close()
    w.on_flow(mkflow(0))
    w.add_event(HealthEvent(1, 1, "c", "m"))
    s = w.stats()
    assert s.dropped_flows == 1 and s.dropped_events == 1 and repo.counts().flows == 0


def test_on_flow_never_waits_for_a_slow_database(setup) -> None:
    repo, run, _ = setup
    repo.block.clear()  # DB への書き込みが固まった
    w = StorageWriter(repo, run, flush_interval_s=0.01, batch_size=5, queue_max=100_000)
    try:
        for i in range(5):  # batch_size に達して、書き込みスレッドが DB で固まる
            w.on_flow(mkflow(i))
        time.sleep(0.1)
        t0 = time.perf_counter()
        for i in range(5, 20_005):
            w.on_flow(mkflow(i))
        elapsed = time.perf_counter() - t0
        assert elapsed < 2.0  # 呼び出し側は待たない(20000 件でも、ほとんど時間がかからない)
        assert w.stats().queued >= 19_000
    finally:
        repo.block.set()
        w.close(timeout_s=20)
    assert repo.counts().flows == 20_005


def test_exporter_interface_matches_flowtable_expectations() -> None:
    from netsentinel.core.interfaces import FlowExporter

    assert isinstance(StorageWriter(MemoryRepository(), 1, start=False), FlowExporter)


def test_writer_works_as_the_exporter_of_a_real_flow_table(setup) -> None:
    """本物の FlowTable に繋ぎ、別の exporter(オラクル)が受け取った記録と、DB の内容が完全に一致する。"""
    from flow_builders import c2s, handshake, s2c, teardown

    from netsentinel.flow import FlowTable

    class Collect:
        def __init__(self) -> None:
            self.records = []

        def on_flow(self, record) -> None:
            self.records.append(record)

        def close(self) -> None:
            pass

    repo, run, _ = setup
    w = StorageWriter(repo, run, flush_interval_s=0.05, batch_size=7)
    oracle = Collect()
    table = FlowTable([oracle, w])
    t = 0.0
    for k in range(40):
        pk = []
        pk += handshake(t, sport=40000 + k)
        pk += [c2s(t + 0.01, sport=40000 + k), s2c(t + 0.02, sport=40000 + k)]
        if k % 3:
            pk += teardown(t + 0.03, sport=40000 + k)
        for s_ in pk:
            table.process(s_)
        t += 0.1
    table.close()  # 残りを SHUTDOWN で出力
    w.close()
    assert len(oracle.records) == 40
    assert sorted(repo.query_flows(FlowQuery(limit=100)), key=lambda r: r.flow_id) == sorted(oracle.records, key=lambda r: r.flow_id)
    assert w.stats().lost == 0


# ---------------------------------------------------------------- TrafficPersister
def make_stats(minutes: dict[int, int]) -> TrafficStats:
    """minutes: 分の番号 → その分のパケット数(tick では入れられないので、内部バケットに直接入れる)。"""
    ts = TrafficStats(StatsConfig(keep_seconds=60, keep_minutes=1000))
    for m, n in minutes.items():
        ts._mins[m] = [n] + [0] * (len(Counters._fields) - 1)  # noqa: SLF001
    return ts


def persister(minutes, grace=120.0):
    ts = make_stats(minutes)
    rows: list[TrafficRow] = []
    return ts, rows, TrafficPersister(ts, rows.append, grace)


def test_persister_saves_a_minute_only_after_the_grace_period() -> None:
    ts, rows, p = persister({10: 5, 11: 7})
    # 分 10 は [600, 660) 秒。grace 120 → 780 秒以降に保存
    assert p.tick(779 * NS) == 0 and not rows
    assert p.tick(780 * NS) == 1 and [r.start_s for r in rows] == [600]
    assert p.tick(839 * NS) == 0
    assert p.tick(840 * NS) == 1 and [r.start_s for r in rows] == [600, 660]  # 分 11 は 840 秒以降


def test_persister_saves_each_minute_exactly_once() -> None:
    ts, rows, p = persister({10: 5, 11: 7, 12: 9})
    for sec in range(0, 2000, 7):
        p.tick(sec * NS)
    assert sorted(r.start_s for r in rows) == [600, 660, 720]
    assert p.finish() == 0 and len(rows) == 3  # 保存済みの分を、終了時に重ねて保存しない
    assert p.saved_minutes == 3


def test_persister_skips_empty_minutes_and_values_are_exact() -> None:
    ts, rows, p = persister({10: 0, 11: 3})
    p.tick(2000 * NS)
    assert [(r.start_s, r.counters.packets_in) for r in rows] == [(660, 3)]


def test_persister_finish_saves_the_partial_current_minute_once() -> None:
    ts, rows, p = persister({10: 5, 11: 7})
    p.tick(700 * NS)  # 分 10 は、まだ grace 内
    assert not rows
    assert p.finish() == 2 and [r.start_s for r in rows] == [600, 660]
    assert p.finish() == 0 and p.tick(10_000 * NS) == 0


def test_persister_first_tick_in_a_late_process_takes_everything_old_enough() -> None:
    ts, rows, p = persister({1: 1, 2: 2, 50: 50})
    p.tick(3200 * NS)  # 分 53 まで(3200-120)//60 = 51 未満
    assert [r.start_s // 60 for r in rows] == [1, 2, 50]


def test_persister_with_zero_grace_and_validation() -> None:
    ts, rows, p = persister({10: 5}, grace=0)
    assert p.tick(660 * NS) == 1
    with pytest.raises(ValueError):
        TrafficPersister(ts, rows.append, -1)


def test_persister_end_to_end_with_real_traffic_stats_sums_to_the_totals() -> None:
    """実際の TrafficStats に、複数の分にまたがるパケットを入れる。DB(加算)の合計 = 数えた総数(保存則)。"""
    import random

    from test_stats_traffic import ps

    rng = random.Random(7)
    ts = TrafficStats(StatsConfig(keep_seconds=120, keep_minutes=1000))
    repo = MemoryRepository()
    repo.migrate()
    w = StorageWriter(repo, repo.start_run(1), start=False)
    p = TrafficPersister(ts, w.add_traffic, grace_s=60)
    total_p = total_b = 0
    t = 1_000_000.0
    while t < 1_000_000 + 1500:
        batch = [ps(t + rng.random(), wire=rng.randint(60, 1500)) for _ in range(rng.randint(0, 5))]
        batch.sort(key=lambda x: x.ts_ns)
        ts.on_packets((), batch)
        total_p += len(batch)
        total_b += sum(x.wire_len for x in batch)
        ts.tick(int((t + 1) * NS))
        p.tick(int((t + 1) * NS))
        t += 1
    p.finish()
    w.flush()
    rows = repo.query_traffic(0, 10**12)
    assert sum(r.counters.packets for r in rows) == total_p == ts.totals().packets
    assert sum(r.counters.bytes for r in rows) == total_b
    assert len({r.start_ns for r in rows}) == len(rows)  # 1 分 1 行(加算されていない = 二重保存なし)


def test_two_processes_in_the_same_minute_add_up() -> None:
    """再起動をまたいで同じ分に数えた 2 つのプロセスの値が、DB で足し合わされる。"""
    from test_stats_traffic import ps

    repo = MemoryRepository()
    repo.migrate()
    for n in (3, 4):
        ts = TrafficStats()
        ts.on_packets((), [ps(6000.0 + i) for i in range(n)])  # どちらも分 100 に入る
        w = StorageWriter(repo, repo.start_run(1), start=False)
        TrafficPersister(ts, w.add_traffic).finish()
        w.flush()
    assert [(r.start_ns // NS, r.counters.packets) for r in repo.query_traffic(0, 10**9)] == [(6000, 7)]


# ---------------------------------------------------------------- アラート
def alert(i: int, msg: str | None = None) -> Alert:
    return Alert(1_700_000_000 * NS + i, "dns", "odd_names", Severity.MEDIUM, "10.0.0.1", "10.0.0.2", msg or f"m{i}", {"i": i})


def test_alerts_are_queued_then_written_with_the_run_id(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock)
    for i in range(3):
        w.add_alert(alert(i))
    assert w.stats().queued == 3 and repo.counts().alerts == 0  # 呼び出し側の中では書かない
    clock.t += 3
    assert w.pump(clock()) == 3
    got = repo.query_alerts()
    assert [a.message for a in got] == ["m2", "m1", "m0"] and {a.run_id for a in got} == {run}
    s = w.stats()
    assert s.written_alerts == 3 and s.dropped_alerts == 0 and s.lost == 0


def test_alert_queue_is_bounded_and_not_pushed_out_by_flows(setup) -> None:
    repo, run, clock = setup
    w = writer(repo, run, clock, queue_max=5)
    for i in range(500):
        w.on_flow(mkflow(i))
    for i in range(AUX_QUEUE_MAX + 4):
        w.add_alert(alert(i))
    s = w.stats()
    assert s.dropped_alerts == 4 and s.dropped_flows == 495 and s.lost == 499


def test_alerts_survive_a_database_outage_in_order(setup) -> None:
    repo, run, clock = setup
    repo.retryable_failures = 2
    w = writer(repo, run, clock)
    for i in range(4):
        w.add_alert(alert(i))
    clock.t += 3
    assert w.pump(clock()) == 0 and w.stats().down and w.stats().queued == 4
    for _ in range(10):
        clock.t += 100
        w.pump(clock())
    assert [a.message for a in repo.query_alerts()] == ["m3", "m2", "m1", "m0"] and not w.stats().down and w.stats().lost == 0


def test_a_poison_alert_is_isolated_and_the_rest_are_kept(setup) -> None:
    repo, run, clock = setup
    repo.poison_alerts = {"m3"}
    w = writer(repo, run, clock)
    for i in range(8):
        w.add_alert(alert(i))
    clock.t += 3
    assert w.pump(clock()) == 7
    assert sorted(a.message for a in repo.query_alerts()) == sorted(f"m{i}" for i in range(8) if i != 3)
    assert w.stats().rejected == 1


def test_close_flushes_pending_alerts(setup) -> None:
    repo, run, clock = setup
    w = StorageWriter(repo, run, flush_interval_s=60.0, batch_size=1000, start=True)
    for i in range(5):
        w.add_alert(alert(i))
    w.close()
    assert repo.counts().alerts == 5
    w.add_alert(alert(9))  # 閉じたあとは捨てて、数える
    assert w.stats().dropped_alerts == 1


# ---------------------------------------------------------------- 保存期間
DAY = 86_400 * NS


def test_cutoffs_and_zero_means_keep_forever() -> None:
    now = 1000 * DAY
    c = cutoffs(RetentionPolicy(flows_days=30, traffic_days=365, events_days=180), now)
    assert c == {"flows": now - 30 * DAY, "traffic": now - 365 * DAY, "events": now - 180 * DAY, "alerts": now - 365 * DAY, "response": now - 365 * DAY,
                 "history": now - 90 * DAY, "runs": now - 180 * DAY}
    c = cutoffs(RetentionPolicy(flows_days=0, traffic_days=7, events_days=10), now)
    assert c["flows"] is None and c["runs"] is None and c["traffic"] == now - 7 * DAY
    assert cutoffs(RetentionPolicy(0, 0, 0, 0, 0, 0), now) == dict.fromkeys(("flows", "traffic", "events", "alerts", "response", "history", "runs"))
    with pytest.raises(ValueError):
        RetentionPolicy(flows_days=-1)


def populated(now: int):
    repo = MemoryRepository()
    repo.migrate()
    old, new = repo.start_run(now - 400 * DAY), repo.start_run(now - DAY)
    repo.end_run(old, now - 399 * DAY, "stopped")
    # フロー: 40 日前 ×5, 29 日前 ×3, 直前 ×2
    flows = [mkflow(i, run_end=now - 40 * DAY - i) for i in range(5)] + [mkflow(10 + i, run_end=now - 29 * DAY - i) for i in range(3)] \
        + [mkflow(20 + i, run_end=now - i) for i in range(2)]
    repo.insert_flows(new, flows)
    repo.add_traffic([TrafficRow((now - d * DAY) // NS // 60 * 60, Counters(packets_in=1)) for d in (400, 366, 364, 1)])
    repo.insert_events(new, [HealthEvent(now - 200 * DAY, 1, "a", "m"), HealthEvent(now - 10 * DAY, 1, "b", "m")])
    return repo, old, new


def test_purge_applies_each_retention_and_keeps_the_rest() -> None:
    now = 1000 * DAY
    repo, old, new = populated(now)
    res = purge(repo, RetentionPolicy(30, 365, 180), now, batch=2)
    assert (res.flows, res.traffic, res.events) == (5, 2, 1) and res.complete and res.batches >= 6
    assert repo.counts().flows == 5 and repo.counts().traffic_minutes == 2 and repo.counts().events == 1
    assert [r.run_id for r in repo.runs()] == [new]  # 古い run は、データが無く、期限も過ぎたので消えた
    assert res.runs == 1 and res.total == 5 + 2 + 1 + 1


def test_purge_applies_the_alert_retention_independently() -> None:
    now = 1000 * DAY
    repo, old, new = populated(now)
    repo.insert_alerts(new, [Alert(now - d * DAY, "dns", "k", Severity.LOW, "", "", f"{d}d", {}) for d in (400, 366, 364, 1)])
    res = purge(repo, RetentionPolicy(30, 365, 180, 365), now, batch=1)
    assert res.alerts == 2 and repo.counts().alerts == 2
    assert sorted(a.message for a in repo.query_alerts()) == ["1d", "364d"]
    res = purge(repo, RetentionPolicy(30, 365, 180, 0), now + 5000 * DAY)  # alerts_days=0 はずっと残す
    assert res.alerts == 0 and repo.counts().alerts == 2


def test_purge_twice_is_a_noop() -> None:
    now = 1000 * DAY
    repo, _, _ = populated(now)
    purge(repo, RetentionPolicy(30, 365, 180), now)
    assert purge(repo, RetentionPolicy(30, 365, 180), now) == PurgeResult(batches=7)  # 種類ごとに 1 回ずつ確認するだけ


def test_purge_with_keep_forever_deletes_nothing() -> None:
    now = 1000 * DAY
    repo, _, _ = populated(now)
    before = repo.counts()
    assert purge(repo, RetentionPolicy(0, 0, 0, 0, 0, 0), now) == PurgeResult()
    assert repo.counts() == before


def test_purge_stops_when_asked_and_resumes_later() -> None:
    now = 1000 * DAY
    repo, _, _ = populated(now)
    stop = {"v": False}
    calls = []

    def pause() -> None:
        calls.append(1)
        stop["v"] = True  # 1 バッチ消したあとで、止める指示

    res = purge(repo, RetentionPolicy(30, 365, 180), now, batch=2, should_stop=lambda: stop["v"], pause=pause)
    assert not res.complete and res.flows == 2 and len(calls) == 1
    res2 = purge(repo, RetentionPolicy(30, 365, 180), now, batch=2)
    assert res2.flows == 3 and res2.complete  # 続きから消せる


def test_purge_max_batches_and_validation() -> None:
    now = 1000 * DAY
    repo, _, _ = populated(now)
    res = purge(repo, RetentionPolicy(30, 365, 180), now, batch=1, max_batches=2)
    assert res.batches == 2 and not res.complete and res.flows == 2
    with pytest.raises(ValueError):
        purge(repo, RetentionPolicy(), now, batch=0)


def test_purge_pauses_between_full_batches_only() -> None:
    repo = MemoryRepository()
    repo.migrate()
    run = repo.start_run(1)
    now = 1000 * DAY
    repo.insert_flows(run, [mkflow(i, run_end=now - 90 * DAY) for i in range(10)])
    pauses = []
    purge(repo, RetentionPolicy(30, 0, 0), now, batch=4, pause=lambda: pauses.append(1))
    assert len(pauses) == 2  # 4 + 4 + 2: 満杯のバッチの後だけ休む(最後の 2 件のあとは休まない)


def test_purger_run_once_records_the_result_and_survives_failures() -> None:
    now = 1000 * DAY
    repo, _, _ = populated(now)
    pg = Purger(repo, RetentionPolicy(30, 365, 180), clock_ns=lambda: now, start=False, pause_s=0)
    r = pg.run_once()
    assert r is not None and r.flows == 5 and pg.runs == 1 and pg.total_deleted == r.total and pg.last_error == ""

    def broken(*a, **k):
        raise StorageError("db down", retryable=True)

    repo.purge_batch = broken  # type: ignore[method-assign]
    assert pg.run_once() is None and pg.failures == 1 and "db down" in pg.last_error and pg.runs == 1


def test_purger_thread_runs_periodically_and_stops_promptly() -> None:
    now = 1000 * DAY
    repo, _, _ = populated(now)
    pg = Purger(repo, RetentionPolicy(30, 365, 180), interval_s=0.05, first_delay_s=0.0, clock_ns=lambda: now, pause_s=0)
    assert wait_for(lambda: pg.runs >= 3, timeout=5)
    t0 = time.monotonic()
    pg.close()
    assert time.monotonic() - t0 < 2 and repo.counts().flows == 5


def test_purger_close_before_first_delay_is_immediate() -> None:
    pg = Purger(MemoryRepository(), RetentionPolicy(), first_delay_s=3600)
    t0 = time.monotonic()
    pg.close()
    assert time.monotonic() - t0 < 2 and pg.runs == 0


def test_purger_validation() -> None:
    for kw in (dict(interval_s=0), dict(batch=0), dict(pause_s=-1), dict(first_delay_s=-1)):
        with pytest.raises(ValueError):
            Purger(MemoryRepository(), RetentionPolicy(), start=False, **kw)
