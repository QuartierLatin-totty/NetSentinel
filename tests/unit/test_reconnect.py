"""ReconnectingFrameSource: 仮の agent(台本どおりに動く)と、本物の agent(AF_UNIX の IPC。止めて、起動し直す)の両方で確かめる。"""

from __future__ import annotations

import os
import random
import threading
import time

import pytest
from conftest import fake_interfaces, wait_for
from fake_engine import FakeEngine, make_frames

from netsentinel.core.errors import AgentError, IpcError
from netsentinel.core.models import FrameBatch, FrameSourceStats
from netsentinel.ipc.client import IpcFrameSource
from netsentinel.ipc.control import ErrorCode
from netsentinel.ipc.reconnect import FATAL_CODES, ReconnectingFrameSource, ReconnectPolicy
from netsentinel.ipc.server import AgentServer
from netsentinel.pipeline import Pipeline


def batch(seq: int = 0, n: int = 2) -> FrameBatch:
    return FrameBatch(seq, 0, 0, tuple(make_frames(n, start=seq * n)))


class Clock:
    """仮の時計。sleep すると時間が進む(待ちを実時間で待たない)。"""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeInner:
    """台本: connect_error / start_error があればそれを出す。batches を順に返し、尽きたら die_with を出す(None なら None を返し続ける)。"""

    def __init__(self, *, connect_error=None, start_error=None, batches=(), die_with=None, kernel_drops=0, agent_drops=0) -> None:
        self.connect_error, self.start_error, self.die_with = connect_error, start_error, die_with
        self.queue = list(batches)
        self.kd, self.ad = kernel_drops, agent_drops
        self.started: list[tuple] = []
        self.closed = self.stopped = False
        self.n = 0

    def connect(self) -> None:
        if self.connect_error:
            raise self.connect_error

    def start(self, iface, *, snaplen=None, bpf_filter=None):
        if self.start_error:
            raise self.start_error
        self.started.append((iface, snaplen, bpf_filter))

    def stop(self):
        self.stopped = True
        return "stopped-status"

    def recv_batch(self, timeout=None):
        if self.queue:
            b = self.queue.pop(0)
            self.n += len(b.frames)
            return b
        if self.die_with is not None:
            raise self.die_with
        return None

    def stats(self):
        return FrameSourceStats(batches=len(self.queue), frames=self.n, kernel_drops=self.kd, agent_drops=self.ad)

    def close(self):
        self.closed = True


def make(inners, **kw):
    clock = Clock()
    it = iter(inners)
    events: list[tuple[str, dict]] = []
    src = ReconnectingFrameSource(lambda: next(it), "eth0", snaplen=128, bpf_filter="tcp", clock=clock, sleep=clock.sleep,
                                  listener=lambda e, f: events.append((e, f)), **kw)
    return src, clock, events


# ---------------------------------------------------------------- ポリシー
def test_policy_backoff_is_exponential_and_capped() -> None:
    p = ReconnectPolicy(initial_s=0.5, max_s=10, factor=2, jitter=0)
    assert [p.delay(i) for i in range(8)] == [0.5, 1, 2, 4, 8, 10, 10, 10]
    assert p.delay(10_000) == 10  # 巨大な試行回数でも、桁あふれしない


def test_policy_jitter_stays_within_bounds_and_never_exceeds_max() -> None:
    p = ReconnectPolicy(initial_s=1, max_s=4, factor=2, jitter=0.1)
    rng = random.Random(1)
    for attempt in range(6):
        base = min(4, 2 ** attempt)
        for _ in range(200):
            d = p.delay(attempt, rng)
            assert base * 0.9 - 1e-9 <= d <= min(4, base * 1.1) + 1e-9
    assert len({p.delay(0, rng) for _ in range(20)}) > 1  # 実際にばらける


@pytest.mark.parametrize("kw", [dict(initial_s=0), dict(initial_s=5, max_s=1), dict(factor=0.5), dict(give_up_after_s=-1),
                                dict(jitter=1.0), dict(jitter=-0.1)])
def test_policy_validation(kw) -> None:
    with pytest.raises(ValueError):
        ReconnectPolicy(**kw)


# ---------------------------------------------------------------- 台本どおりの agent
def test_passes_batches_through_and_starts_with_the_requested_settings() -> None:
    inner = FakeInner(batches=[batch(0), batch(1)])
    src, _, events = make([inner])
    assert src.connect() is True and src.connected
    assert inner.started == [("eth0", 128, "tcp")]
    assert src.recv_batch(0.1).batch_seq == 0 and src.recv_batch(0.1).batch_seq == 1 and src.recv_batch(0.1) is None
    st = src.stats()
    assert st.frames == 4 and st.reconnects == 0 and st.connected is True
    assert events == [("connected", {})]


def test_agent_not_up_yet_is_not_an_error_and_backs_off_then_connects() -> None:
    down = [FakeInner(connect_error=IpcError("no socket")) for _ in range(4)]
    up = FakeInner(batches=[batch(0)])
    src, clock, events = make([*down, up], policy=ReconnectPolicy(initial_s=0.5, max_s=3, factor=2, jitter=0))
    assert src.connect() is False and not src.connected  # agent より先に起動しても、落ちない
    assert src.stats().connected is False
    got = None
    for _ in range(20):
        got = src.recv_batch(timeout=10)
        if got is not None:
            break
        # 次の試行まで待つだけ(取り込み側が忙しく回らない)
    assert got is not None and got.batch_seq == 0 and src.connected
    assert clock.sleeps[:3] == [0.5, 1.0, 2.0]  # 失敗ごとに間隔が伸びる(3 回目以降は上限 3)
    assert src.stats().reconnects == 0  # 最初の接続は「再接続」ではない
    assert [e for e, _ in events] == ["connected"]


def test_waits_are_clamped_to_the_poll_timeout() -> None:
    src, clock, _ = make([FakeInner(connect_error=IpcError("x"))], policy=ReconnectPolicy(initial_s=30, max_s=30, jitter=0))
    src.connect()
    assert src.recv_batch(timeout=0.1) is None
    assert clock.sleeps == [0.1]  # 30 秒待つ間も、0.1 秒ごとに Pipeline へ制御を返す(停止要求を見られる)


def test_mid_stream_disconnect_then_reconnect_accumulates_stats_across_sessions() -> None:
    first = FakeInner(batches=[batch(0, 3)], die_with=IpcError("agent が data 接続を閉じました"), kernel_drops=5, agent_drops=1)
    second = FakeInner(batches=[batch(0, 2)], kernel_drops=7, agent_drops=2)  # 新しい agent は 0 から数え直す
    src, clock, events = make([first, second], policy=ReconnectPolicy(initial_s=1, jitter=0))
    src.connect()
    assert src.recv_batch(0.1).frames
    assert src.recv_batch(0.1) is None  # 切断を検知。例外にしない
    assert not src.connected and first.closed and src.stats().connected is False
    clock.now += 5  # 5 秒、切れていた
    assert src.recv_batch(0.1) is None  # すぐ 1 回再接続を試す(次の呼び出しで取れる)
    b = src.recv_batch(0.1)
    assert b is not None and src.connected
    st = src.stats()
    assert st.reconnects == 1 and st.connected
    assert st.frames == 3 + 2 and st.kernel_drops == 5 + 7 and st.agent_drops == 1 + 2  # 再接続をまたいで積み上がる
    assert [e for e, _ in events] == ["connected", "disconnected", "reconnected"]
    assert events[2][1]["reconnects"] == 1 and events[2][1]["downtime_s"] >= 5
    assert src.downtime_s >= 5


def test_downtime_counts_the_ongoing_outage() -> None:
    src, clock, _ = make([FakeInner(die_with=IpcError("x")), FakeInner(connect_error=IpcError("down"))],
                         policy=ReconnectPolicy(initial_s=1, max_s=1, jitter=0))
    src.connect()
    src.recv_batch(0.1)
    clock.now += 10
    assert 10 <= src.downtime_s < 11


def test_repeated_flapping_counts_every_reconnect() -> None:
    inners = [FakeInner(die_with=IpcError("x")) for _ in range(4)] + [FakeInner()]
    src, clock, events = make(inners, policy=ReconnectPolicy(initial_s=0.1, max_s=0.1, jitter=0))
    src.connect()
    for _ in range(40):
        src.recv_batch(0.05)
        if src.stats().reconnects == 4 and src.connected:
            break
    assert src.stats().reconnects == 4
    assert [e for e, _ in events].count("disconnected") == 4


@pytest.mark.parametrize("code", sorted(FATAL_CODES))
def test_configuration_errors_are_fatal_immediately_at_first_connect(code: str) -> None:
    src, _, _ = make([FakeInner(start_error=AgentError(code, "no"))])
    with pytest.raises(AgentError) as e:
        src.connect()
    assert e.value.code == code


def test_configuration_error_after_a_restart_is_fatal_too() -> None:
    """agent が新しい設定(許可リスト)で起動し直して、もう許可されない: 待っても直らないので終える。"""
    src, clock, _ = make([FakeInner(die_with=IpcError("x")), FakeInner(start_error=AgentError(ErrorCode.NOT_ALLOWED, "iface"))],
                         policy=ReconnectPolicy(initial_s=0.1, jitter=0))
    src.connect()
    src.recv_batch(0.1)
    with pytest.raises(AgentError) as e:
        src.recv_batch(0.1)
    assert e.value.code == ErrorCode.NOT_ALLOWED


@pytest.mark.parametrize("code", [ErrorCode.CAPTURE_ERROR, ErrorCode.ALREADY_RUNNING, ErrorCode.NO_DATA_CLIENT, ErrorCode.INTERNAL])
def test_transient_agent_errors_are_retried(code: str) -> None:
    bad = FakeInner(start_error=AgentError(code, "later"))
    good = FakeInner(batches=[batch(0)])
    src, clock, _ = make([bad, good], policy=ReconnectPolicy(initial_s=0.1, jitter=0))
    assert src.connect() is False and bad.closed  # 失敗した接続は閉じる(ソケットを漏らさない)
    got = None
    for _ in range(5):
        got = src.recv_batch(1)
    assert got is not None or src.connected


def test_unexpected_oserror_during_connect_is_retried() -> None:
    src, _, _ = make([FakeInner(connect_error=ConnectionRefusedError("refused")), FakeInner()])
    assert src.connect() is False and "refused" in src.last_error


def test_gives_up_after_the_configured_time() -> None:
    inners = [FakeInner(connect_error=IpcError("down")) for _ in range(50)]
    src, clock, _ = make(inners, policy=ReconnectPolicy(initial_s=1, max_s=1, give_up_after_s=5, jitter=0))
    src.connect()
    with pytest.raises(IpcError) as e:
        for _ in range(50):
            src.recv_batch(1)
    assert "5 秒以上" in str(e.value) and 5 <= clock.now - 1000 < 8


def test_never_gives_up_by_default() -> None:
    inners = [FakeInner(connect_error=IpcError("down")) for _ in range(200)]
    src, clock, _ = make(inners, policy=ReconnectPolicy(initial_s=1, max_s=1, jitter=0))
    src.connect()
    for _ in range(190):
        assert src.recv_batch(1) is None
    assert clock.now - 1000 > 90  # 190 回の呼び出し = およそ 95 回の試行(待つ呼び出しと、試す呼び出しが交互)


def test_stop_delegates_and_returns_the_agent_status() -> None:
    inner = FakeInner()
    src, _, _ = make([inner])
    src.connect()
    assert src.stop() == "stopped-status" and inner.stopped


def test_stop_while_disconnected_is_a_noop_and_prevents_reconnecting() -> None:
    nxt = FakeInner()
    src, clock, _ = make([FakeInner(die_with=IpcError("x")), nxt], policy=ReconnectPolicy(initial_s=0.1, jitter=0))
    src.connect()
    src.recv_batch(0.1)  # 切れた
    assert src.stop() is None
    for _ in range(5):
        assert src.recv_batch(0.1) is None
    assert not src.connected and nxt.started == []  # 停止要求のあとは、再接続しない


def test_stop_when_agent_already_died_does_not_raise() -> None:
    class Dead(FakeInner):
        def stop(self):
            raise IpcError("agent が control 接続を閉じました")

    src, _, _ = make([Dead()])
    src.connect()
    assert src.stop() is None


def test_disconnect_during_stop_is_reported_not_reconnected() -> None:
    src, _, _ = make([FakeInner(die_with=IpcError("closed"))])
    src.connect()
    src.stop()
    with pytest.raises(IpcError):
        src.recv_batch(0.1)  # 停止中の切断は従来どおり Pipeline に伝える


def test_connection_that_completes_after_stop_is_stopped_and_discarded() -> None:
    late = FakeInner()
    src, _, _ = make([FakeInner(connect_error=IpcError("x")), late])
    src.connect()
    src._stopping = True  # noqa: SLF001  接続を試みている最中に、停止が要求された
    src._attempt()  # noqa: SLF001
    assert late.stopped and late.closed and not src.connected


def test_close_closes_the_inner_and_then_recv_fails() -> None:
    inner = FakeInner()
    src, _, _ = make([inner])
    src.connect()
    src.close()
    assert inner.closed and not src.connected
    with pytest.raises(IpcError):
        src.recv_batch(0.1)
    src.close()  # 何度呼んでも安全


def test_listener_failures_do_not_break_the_source() -> None:
    clock = Clock()
    inners = iter([FakeInner(die_with=IpcError("x")), FakeInner(batches=[batch(0)])])

    def bad(event, fields):
        raise RuntimeError("listener bug")

    src = ReconnectingFrameSource(lambda: next(inners), "eth0", clock=clock, sleep=clock.sleep, listener=bad,
                                  policy=ReconnectPolicy(initial_s=0.1, jitter=0))
    src.connect()
    src.recv_batch(0.1)
    assert src.recv_batch(0.1) is None and src.recv_batch(0.1) is not None


# ---------------------------------------------------------------- Pipeline と一緒に
def test_pipeline_keeps_running_across_an_outage_and_counts_everything() -> None:
    inners = [FakeInner(batches=[batch(0, 5), batch(1, 5)], die_with=IpcError("agent died")),
              FakeInner(batches=[batch(0, 7)])]
    src = ReconnectingFrameSource(lambda: inners.pop(0), "eth0", policy=ReconnectPolicy(initial_s=0.05, max_s=0.05, jitter=0))
    got: list[FrameBatch] = []

    class Sink:
        def handle(self, b):
            got.append(b)

        def close(self):
            pass

    pipe = Pipeline(src, [Sink()], stopper=src.stop, poll_s=0.02)
    src.connect()
    t = threading.Thread(target=pipe.run)
    t.start()
    assert wait_for(lambda: sum(len(b.frames) for b in got) == 17)  # 切れる前の 10 + 戻ったあとの 7
    pipe.stop()
    t.join(10)
    assert not t.is_alive()
    assert pipe.stats().end_reason == "stopped" and pipe.stats().source.reconnects == 1


# ---------------------------------------------------------------- 本物の agent(止めて、起動し直す)
def start_agent(env, engines) -> AgentServer:
    used = iter(engines)
    server = AgentServer(env.config, engine_factory=lambda iface, snaplen, flt: next(used), interface_lister=fake_interfaces)
    server.start()
    return server


def test_real_agent_restart_is_survived_and_capture_resumes(make_env) -> None:
    env = make_env(engines=[FakeEngine(make_frames(30))], connect=False)
    uid = frozenset({os.geteuid()})
    src = ReconnectingFrameSource(lambda: IpcFrameSource(env.run_dir, timeout=3.0, agent_uids=uid), "fake0",
                                  policy=ReconnectPolicy(initial_s=0.05, max_s=0.2, jitter=0))
    assert src.connect() is True
    got: list[int] = []

    def drain(until: int, timeout: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(got) < until:
            b = src.recv_batch(0.05)
            if b is not None:
                got.extend(f.ts_ns for f in b.frames)
        return len(got) >= until

    assert drain(30)
    env.server.close()  # agent が落ちた(更新・クラッシュ)
    deadline = time.monotonic() + 5
    while src.connected and time.monotonic() < deadline:
        src.recv_batch(0.05)
    assert not src.connected and src.stats().connected is False  # 検知した。例外にはならない
    second = start_agent(env, [FakeEngine(make_frames(20, start=1000))])  # agent が戻った
    try:
        assert drain(50)  # 再接続して、新しい agent のフレームが届く
        st = src.stats()
        assert st.reconnects == 1 and st.connected and st.frames == 50
    finally:
        src.close()
        second.close()


def test_real_agent_rejection_after_restart_with_a_different_allow_list_is_fatal(make_env) -> None:
    import dataclasses

    env = make_env(engines=[FakeEngine(make_frames(5))], connect=False)
    uid = frozenset({os.geteuid()})
    src = ReconnectingFrameSource(lambda: IpcFrameSource(env.run_dir, timeout=3.0, agent_uids=uid), "fake0",
                                  policy=ReconnectPolicy(initial_s=0.05, max_s=0.1, jitter=0))
    src.connect()
    env.server.close()
    strict = dataclasses.replace(env.config, allowed_interfaces=frozenset({"other0"}))  # 設定を変えて起動し直した
    env2 = type(env)(server=None, source=None, run_dir=env.run_dir, config=strict)  # type: ignore[arg-type]
    server = AgentServer(strict, engine_factory=lambda *a: FakeEngine(), interface_lister=fake_interfaces)
    server.start()
    try:
        with pytest.raises(AgentError) as e:
            for _ in range(200):
                src.recv_batch(0.05)
        assert e.value.code == ErrorCode.NOT_ALLOWED
    finally:
        src.close()
        server.close()
    assert env2 is not None


def test_real_agent_not_running_yet_then_started(make_env, run_dir) -> None:
    uid = frozenset({os.geteuid()})
    src = ReconnectingFrameSource(lambda: IpcFrameSource(run_dir, timeout=1.0, agent_uids=uid), "fake0",
                                  policy=ReconnectPolicy(initial_s=0.05, max_s=0.1, jitter=0))
    assert src.connect() is False  # ソケットがまだ無い
    env = make_env(engines=[FakeEngine(make_frames(12))], connect=False)  # agent が後から起動
    total = 0
    deadline = time.monotonic() + 8
    while total < 12 and time.monotonic() < deadline:
        b = src.recv_batch(0.05)
        total += len(b.frames) if b else 0
    src.close()
    assert total == 12 and env is not None


def test_give_up_boundary_is_inclusive() -> None:
    """切れてからちょうど give_up_after_s の試行で、諦める(その手前の試行では諦めない)。"""
    inners = [FakeInner(connect_error=IpcError("down")) for _ in range(10)]
    src, clock, _ = make(inners, policy=ReconnectPolicy(initial_s=5, max_s=5, give_up_after_s=5, jitter=0))
    src.connect()  # t = 1000 に切れた。次の試行は 1005
    clock.now = 1004.0
    assert src.recv_batch(0.5) is None  # 待つだけ(試行しない)
    clock.now = 1005.0  # ちょうど 5 秒
    with pytest.raises(IpcError):
        src.recv_batch(0.5)


def test_stats_accumulate_over_three_sessions() -> None:
    sessions = [FakeInner(batches=[batch(0, 2)], die_with=IpcError("x"), kernel_drops=1, agent_drops=10),
                FakeInner(batches=[batch(0, 3)], die_with=IpcError("x"), kernel_drops=2, agent_drops=20),
                FakeInner(batches=[batch(0, 4)], kernel_drops=4, agent_drops=40)]
    src, clock, _ = make(sessions, policy=ReconnectPolicy(initial_s=0.1, jitter=0))
    src.connect()
    for _ in range(40):
        src.recv_batch(0.05)
        if src.stats().reconnects == 2 and src.stats().frames == 9:
            break
    st = src.stats()
    assert (st.frames, st.kernel_drops, st.agent_drops, st.reconnects) == (9, 7, 70, 2)  # 3 回の起動の合計(最後の値に置き換わらない)
