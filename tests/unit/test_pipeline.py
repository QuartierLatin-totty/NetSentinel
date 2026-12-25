"""Pipeline(FrameSource → キュー → FrameSink 群)のテスト。"""

from __future__ import annotations

import random
import threading
import time
from collections import deque

import pytest
from conftest import wait_for
from fake_engine import make_frames

from netsentinel.core.errors import IpcError, SourceExhausted
from netsentinel.core.models import FrameBatch, FrameSourceStats
from netsentinel.pipeline import Pipeline
from netsentinel.pipeline.pipeline import FRAME_OVERHEAD_BYTES, batch_cost


def make_batch(seq: int, count: int = 3) -> FrameBatch:
    return FrameBatch(batch_seq=seq, kernel_drops=0, agent_drops=0, frames=tuple(make_frames(count, start=seq * 1000)))


class ScriptedSource:
    """用意したバッチを順に返し、尽きたら end(例外)を送出する FrameSource。"""

    def __init__(self, batches: list[FrameBatch], end: BaseException | None = None, *, gap_s: float = 0.0) -> None:
        self._batches = deque(batches)
        self._end = end if end is not None else SourceExhausted("done")
        self._gap = gap_s
        self.closed = False

    def recv_batch(self, timeout: float | None = None) -> FrameBatch | None:
        if self._batches:
            if self._gap:
                time.sleep(self._gap)
            return self._batches.popleft()
        raise self._end

    def stats(self) -> FrameSourceStats:
        return FrameSourceStats()

    def close(self) -> None:
        self.closed = True


class EndlessSource:
    """止めどなくバッチを返す(止め方の検証用)。stop() で最後に1バッチだけ余分に出す、IPC の final batch を模す。"""

    def __init__(self, *, extra_after_stop: bool = False) -> None:
        self.seq = 0
        self.stopped = threading.Event()
        self._extra = extra_after_stop
        self._extra_sent = False
        self._extra_ready = threading.Event()
        self.stop_calls = 0

    def recv_batch(self, timeout: float | None = None) -> FrameBatch | None:
        if self.stopped.is_set():
            if self._extra and self._extra_ready.is_set() and not self._extra_sent:
                self._extra_sent = True
                return make_batch(999_999, 1)
            time.sleep(min(timeout or 0.01, 0.01))
            return None
        self.seq += 1
        time.sleep(0.0005)
        return make_batch(self.seq, 1)

    def stop(self) -> str:
        self.stop_calls += 1
        self.stopped.set()  # 以降の recv_batch は、新しいバッチを出さなくなる
        time.sleep(0.1)  # IPC の stop のように、少し時間がかかる(その間 reader が読み続けないと、最終バッチを取りこぼす)
        self._extra_ready.set()  # 最終バッチは、stop の処理の最後に届く
        time.sleep(0.05)
        return "stopped-status"

    def stats(self) -> FrameSourceStats:
        return FrameSourceStats()

    def close(self) -> None:
        pass


class Recorder:
    def __init__(self, delay_s: float = 0.0) -> None:
        self.batches: list[FrameBatch] = []
        self.closed = 0
        self._delay = delay_s

    def handle(self, batch: FrameBatch) -> None:
        if self._delay:
            time.sleep(self._delay)
        self.batches.append(batch)

    def close(self) -> None:
        self.closed += 1

    @property
    def frames(self) -> int:
        return sum(len(b.frames) for b in self.batches)


class Failing(Recorder):
    def __init__(self, fail_on: set[int] | None = None, *, always: bool = False) -> None:
        super().__init__()
        self.fail_on, self.always, self.calls = fail_on or set(), always, 0

    def handle(self, batch: FrameBatch) -> None:
        self.calls += 1
        if self.always or self.calls in self.fail_on:
            raise OSError("disk full")
        super().handle(batch)


def check_conservation(stats) -> None:
    assert stats.frames_in == stats.frames_out + stats.frames_dropped
    assert stats.batches_in == stats.batches_out + stats.batches_dropped


# ============ 基本の流れ ============


def test_all_batches_reach_every_sink_in_order_and_sinks_are_closed() -> None:
    batches = [make_batch(i) for i in range(1, 21)]
    a, b = Recorder(), Recorder()
    stats = Pipeline(ScriptedSource(batches), [a, b]).run()
    assert a.batches == batches and b.batches == batches
    assert (a.closed, b.closed) == (1, 1)
    assert (stats.batches_in, stats.frames_in, stats.frames_out, stats.frames_dropped) == (20, 60, 60, 0)
    assert stats.end_reason == "exhausted" and not stats.sink_errors and stats.queue_depth == 0
    check_conservation(stats)


def test_empty_source_and_no_sinks_are_fine() -> None:
    assert Pipeline(ScriptedSource([]), []).run().end_reason == "exhausted"


def test_run_can_only_be_called_once() -> None:
    p = Pipeline(ScriptedSource([]), [])
    p.run()
    with pytest.raises(RuntimeError):
        p.run()


@pytest.mark.parametrize("kwargs", [{"overflow": "maybe"}, {"queue_batches": 0}, {"max_sink_errors": 0}, {"queue_bytes": 0}, {"queue_bytes": -5}])
def test_invalid_arguments(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        Pipeline(ScriptedSource([]), [], **kwargs)


def test_same_class_sinks_get_distinct_names_in_error_stats() -> None:
    stats = Pipeline(ScriptedSource([make_batch(1)]), [Failing(always=True), Failing(always=True)]).run()
    assert stats.sink_errors == {"Failing": 1, "Failing#2": 1}


# ============ 取りこぼしの会計(③ core キュー) ============


def test_drop_mode_never_blocks_the_reader_and_counts_every_lost_frame() -> None:
    batches = [make_batch(i, 5) for i in range(1, 201)]
    slow = Recorder(delay_s=0.002)
    stats = Pipeline(ScriptedSource(batches), [slow], queue_batches=4, overflow="drop").run()
    assert stats.frames_dropped > 0 and stats.batches_dropped > 0
    assert stats.frames_in == 1000 and slow.frames == stats.frames_out
    check_conservation(stats)
    # 届いたバッチは、元の順序を保った部分列になっている(並び替わらない)
    seqs = [b.batch_seq for b in slow.batches]
    assert seqs == sorted(seqs)
    assert stats.total_drops == stats.frames_dropped  # source 側の取りこぼしは 0 なので


def test_block_mode_loses_nothing_even_with_a_slow_sink() -> None:
    batches = [make_batch(i, 5) for i in range(1, 101)]
    slow = Recorder(delay_s=0.001)
    stats = Pipeline(ScriptedSource(batches), [slow], queue_batches=2, overflow="block").run()
    assert slow.batches == batches and stats.frames_dropped == 0
    check_conservation(stats)


@pytest.mark.parametrize("seed", range(8))
def test_conservation_holds_for_random_workloads(seed: int) -> None:
    rng = random.Random(seed)
    batches = [make_batch(i, rng.randint(0, 20)) for i in range(1, rng.randint(30, 150))]
    sinks = [Recorder(delay_s=rng.choice([0, 0.0005, 0.002])) for _ in range(rng.randint(1, 3))]
    stats = Pipeline(ScriptedSource(batches), sinks, queue_batches=rng.randint(1, 8),
                     overflow=rng.choice(["drop", "block"])).run()
    check_conservation(stats)
    assert stats.frames_in == sum(len(b.frames) for b in batches)
    assert all(s.frames == stats.frames_out for s in sinks)  # sink が失敗しない限り、受け取った数は同じ


# ============ sink の失敗の隔離 ============


def test_a_failing_sink_does_not_affect_the_others_and_is_disabled_after_consecutive_failures() -> None:
    good, bad = Recorder(), Failing(always=True)
    stats = Pipeline(ScriptedSource([make_batch(i) for i in range(1, 31)]), [bad, good], max_sink_errors=5).run()
    assert good.frames == 90 and stats.frames_out == 90
    assert bad.calls == 5 and stats.sink_errors == {"Failing": 5} and stats.disabled_sinks == ("Failing",)


def test_intermittent_failures_do_not_disable_a_sink() -> None:
    flaky = Failing(fail_on={2, 4, 6, 8, 10, 12, 14, 16})  # 連続はしない
    stats = Pipeline(ScriptedSource([make_batch(i) for i in range(1, 21)]), [flaky], max_sink_errors=2).run()
    assert stats.disabled_sinks == () and stats.sink_errors == {"Failing": 8} and len(flaky.batches) == 12


def test_close_errors_are_counted_and_other_sinks_still_closed() -> None:
    class BadClose(Recorder):
        def close(self) -> None:
            raise OSError("boom")

    after = Recorder()
    stats = Pipeline(ScriptedSource([make_batch(1)]), [BadClose(), after]).run()
    assert after.closed == 1 and stats.sink_errors == {"BadClose": 1}


# ============ source の異常終了 ============


def test_source_error_is_raised_after_queued_batches_are_delivered_and_sinks_closed() -> None:
    sink = Recorder(delay_s=0.001)
    p = Pipeline(ScriptedSource([make_batch(i) for i in range(1, 11)], end=IpcError("agent died")), [sink],
                 queue_batches=64)
    with pytest.raises(IpcError, match="agent died"):
        p.run()
    assert len(sink.batches) == 10 and sink.closed == 1  # 保存済みの分は失われない
    stats = p.stats()
    assert stats.end_reason == "source_error"
    check_conservation(stats)


# ============ 停止 ============


def start_in_thread(pipeline: Pipeline) -> tuple[threading.Thread, list]:
    result: list = []

    def target() -> None:
        try:
            result.append(pipeline.run())
        except BaseException as exc:  # noqa: BLE001
            result.append(exc)

    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t, result


def test_stop_ends_an_endless_source_without_a_stopper() -> None:
    sink = Recorder()
    p = Pipeline(EndlessSource(), [sink], poll_s=0.02)
    t, result = start_in_thread(p)
    assert wait_for(lambda: sink.frames > 5)
    p.stop()
    t.join(5)
    assert not t.is_alive() and result[0].end_reason == "stopped" and sink.closed == 1
    check_conservation(result[0])


def test_stopper_runs_once_while_reader_keeps_reading_so_final_batch_is_delivered() -> None:
    """IPC の stop は最後のバッチを送ってくる。stopper の実行中も読み続け、取りこぼさないこと。"""
    source = EndlessSource(extra_after_stop=True)
    sink = Recorder()
    p = Pipeline(source, [sink], poll_s=0.02, stopper=source.stop)
    t, result = start_in_thread(p)
    assert wait_for(lambda: sink.frames > 3)
    p.stop()
    p.stop()  # 何度呼んでも stopper は1回だけ
    t.join(5)
    assert not t.is_alive()
    assert source.stop_calls == 1 and p.stop_result == "stopped-status" and p.stop_error is None
    assert sink.batches[-1].batch_seq == 999_999  # 停止後に届いた最終バッチも、sink まで届く
    assert result[0].end_reason == "stopped"
    check_conservation(result[0])


def test_stopper_failure_is_recorded_and_the_run_still_ends() -> None:
    class Source(EndlessSource):
        def stop(self) -> str:
            self.stopped.set()
            raise IpcError("stop failed")

    source = Source()
    p = Pipeline(source, [Recorder()], poll_s=0.02, stopper=source.stop)
    t, _ = start_in_thread(p)
    time.sleep(0.1)
    p.stop()
    t.join(5)
    assert not t.is_alive() and isinstance(p.stop_error, IpcError)


def test_stop_unblocks_a_blocked_reader_in_block_mode() -> None:
    class Stuck(Recorder):
        def __init__(self) -> None:
            super().__init__()
            self.release = threading.Event()

        def handle(self, batch: FrameBatch) -> None:
            self.release.wait(10)

    stuck = Stuck()
    p = Pipeline(EndlessSource(), [stuck], queue_batches=2, overflow="block", poll_s=0.02)
    t, _ = start_in_thread(p)
    time.sleep(0.2)  # キューが満杯になり、reader が put で待つ
    p.stop()
    stuck.release.set()
    t.join(5)
    assert not t.is_alive()


def test_exception_escaping_the_consumer_does_not_deadlock_or_leak_threads() -> None:
    class Interrupt(Recorder):
        def handle(self, batch: FrameBatch) -> None:
            raise KeyboardInterrupt

    sink = Interrupt()
    p = Pipeline(EndlessSource(), [sink], queue_batches=2, poll_s=0.02)
    t, result = start_in_thread(p)
    t.join(10)
    assert not t.is_alive() and isinstance(result[0], KeyboardInterrupt) and sink.closed == 1
    assert not any(th.name == "pipeline-reader" and th.is_alive() for th in threading.enumerate())


# ============ キューのバイト数の上限(Step 23) ============


def test_batch_cost_is_frame_bytes_plus_a_fixed_overhead_per_frame() -> None:
    b = make_batch(1, 4)
    assert batch_cost(b) == sum(f.cap_len for f in b.frames) + FRAME_OVERHEAD_BYTES * 4
    assert batch_cost(make_batch(2, 0)) == 0


def test_drop_mode_keeps_the_queue_under_the_byte_limit_and_counts_what_it_drops() -> None:
    batches = [make_batch(i, 5) for i in range(1, 301)]
    one = batch_cost(batches[0])
    limit = one * 3  # バッチ数の上限(256)よりずっと手前で、バイト数の上限に届く
    slow = Recorder(delay_s=0.003)
    stats = Pipeline(ScriptedSource(batches), [slow], queue_bytes=limit, overflow="drop").run()
    assert stats.frames_dropped > 0
    assert stats.queue_bytes_peak <= limit  # 同じ大きさのバッチだけなので、超えない
    assert stats.queue_bytes == 0  # 終わったら全部返している
    check_conservation(stats)
    assert stats.frames_in == 1500 and slow.frames == stats.frames_out


def test_a_batch_bigger_than_the_whole_limit_is_accepted_when_the_queue_is_empty() -> None:
    batches = [make_batch(1, 50)]
    stats = Pipeline(ScriptedSource(batches), [Recorder()], queue_bytes=10, overflow="drop").run()
    assert stats.frames_dropped == 0 and stats.frames_out == 50  # 空のキューには入る(読んだものを黙って全部捨てない)
    assert stats.queue_bytes_peak == batch_cost(batches[0])


def test_block_mode_loses_nothing_with_a_tiny_byte_limit() -> None:
    batches = [make_batch(i, 5) for i in range(1, 121)]
    slow = Recorder(delay_s=0.0005)
    stats = Pipeline(ScriptedSource(batches), [slow], queue_bytes=batch_cost(batches[0]), overflow="block").run()
    assert slow.batches == batches and stats.frames_dropped == 0 and stats.queue_bytes == 0
    check_conservation(stats)
    assert stats.queue_bytes_peak <= batch_cost(batches[0])


def test_no_byte_limit_keeps_the_old_behaviour_but_still_measures() -> None:
    batches = [make_batch(i, 5) for i in range(1, 51)]
    stats = Pipeline(ScriptedSource(batches), [Recorder(delay_s=0.001)], overflow="block").run()
    assert stats.frames_dropped == 0 and stats.queue_bytes_peak > 0 and stats.queue_bytes == 0


def test_stop_unblocks_a_reader_that_waits_for_bytes_in_block_mode() -> None:
    class Stuck(Recorder):
        def __init__(self) -> None:
            super().__init__()
            self.release = threading.Event()

        def handle(self, batch: FrameBatch) -> None:
            self.release.wait(10)

    stuck = Stuck()
    p = Pipeline(EndlessSource(), [stuck], queue_batches=100, queue_bytes=batch_cost(make_batch(1, 1)), overflow="block", poll_s=0.02)
    t, _ = start_in_thread(p)
    time.sleep(0.2)  # バイト数の上限で、reader が待つ(バッチ数の上限には届かない)
    assert p.stats().queue_depth <= 2
    p.stop()
    stuck.release.set()
    t.join(5)
    assert not t.is_alive()


def test_the_byte_count_is_returned_when_the_consumer_dies_and_the_queue_is_drained() -> None:
    class Interrupt(Recorder):
        def handle(self, batch: FrameBatch) -> None:
            raise KeyboardInterrupt

    p = Pipeline(EndlessSource(), [Interrupt()], queue_bytes=batch_cost(make_batch(1, 1)), overflow="block", poll_s=0.02)
    t, result = start_in_thread(p)
    t.join(10)
    assert not t.is_alive() and isinstance(result[0], KeyboardInterrupt)
    assert p.stats().queue_bytes == 0


def test_byte_accounting_is_exact_for_random_batch_sizes() -> None:
    rng = random.Random(7)
    batches = [make_batch(i, rng.randint(0, 30)) for i in range(1, 200)]
    limit = max(batch_cost(b) for b in batches) * 2
    stats = Pipeline(ScriptedSource(batches), [Recorder(delay_s=0.0005)], queue_bytes=limit, overflow=rng.choice(["drop", "block"])).run()
    check_conservation(stats)
    assert stats.queue_bytes == 0
    assert stats.queue_bytes_peak <= limit  # 入る条件は「いまの量 + このバッチ <= 上限」(空のときだけ例外。ここでは上限が最大のバッチの 2 倍)
