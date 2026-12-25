"""障害と攻撃への耐性(Step 23): 「DB が止まる」「過負荷」「偽装・壊れた入力」「再起動」が重なっても、
すべての上限が保たれ、解析は止まらず、起きたことが数えられて健全性に出る。

個々の部品の試験(test_storage_writer / test_pipeline / test_reconnect など)は別にある。ここは、それらを実際の解析器と
実際の攻撃のシナリオ(loadtest.scenarios)につないで、組み合わせたときに上限が崩れないことを確かめる。
"""

from __future__ import annotations

import random
import threading
from pathlib import Path

import pytest
from test_storage_writer import ScriptedRepo

from netsentinel.config.schema import AppConfig, LoggingSection, ServiceSection, StorageSection
from netsentinel.core.models import FlowQuery, HealthLevel, RawFrame
from netsentinel.core.models.raw_frame import Direction, LinkType
from netsentinel.detect import DetectConfig
from netsentinel.flow import FlowConfig
from netsentinel.loadtest import SCENARIOS, GeneratedSource
from netsentinel.loadtest.service_bench import _SyntheticService, service_config
from netsentinel.pipeline import Pipeline
from netsentinel.pipeline.pipeline import batch_cost
from netsentinel.service.monitor import Monitor
from netsentinel.storage import SqlRepository, SqliteConnector
from netsentinel.storage.writer import AUX_QUEUE_MAX, StorageWriter

QUIET = LoggingSection(level="ERROR", stats_interval_s=0)


def run_live_like(name: str, count: int, *, queue_bytes: int | None = None, queue_max: int = 300, repo: ScriptedRepo | None = None,
                  max_flows: int = 2000, sink_delay_s: float = 0.0):
    """取り込みを「ライブと同じ」(溢れたら捨てる)にして、Monitor + 書き込み層(DB が壊れているかもしれない)を動かす。"""
    repo = repo or ScriptedRepo()
    repo.migrate()
    writer = StorageWriter(repo, repo.start_run(1), flush_interval_s=0.05, batch_size=50, queue_max=queue_max, overflow="drop", backoff_initial_s=0.01, backoff_max_s=0.05)
    mon = Monitor(name, wall_clock=False, flow_config=FlowConfig(max_flows=max_flows, max_unanswered=max_flows // 2), flow_exporters=[writer],
                  detect_config=DetectConfig(), on_alert=[writer.add_alert],
                  storage_probe=lambda: (writer.stats().down, True, writer.stats().lost))
    sink = mon.make_sink()
    if sink_delay_s:
        real = sink.handle

        def slow(batch):  # type: ignore[no-untyped-def]
            threading.Event().wait(sink_delay_s)
            real(batch)

        sink.handle = slow  # type: ignore[method-assign]
    pipeline = Pipeline(GeneratedSource(SCENARIOS[name](count, pps=2000)), [sink], queue_bytes=queue_bytes, overflow="drop")
    mon.pipeline = pipeline
    mon.view()  # 健全性の基準(増分の起点)を、取り込みの前に取る(サービスと同じ)
    stats = pipeline.run()
    return mon, writer, stats, repo


@pytest.mark.parametrize("name", ["syn_flood", "tls_flood", "saturate"])
def test_database_down_during_an_attack_keeps_every_queue_bounded_and_analysis_complete(name: str) -> None:
    repo = ScriptedRepo()
    repo.retryable_failures = 10**9  # DB が最初から最後まで落ちている
    mon, writer, stats, _ = run_live_like(name, 40_000, queue_max=300, repo=repo, max_flows=1000)
    try:
        assert mon.sink is not None and mon.sink.stats().packets == 40_000  # 解析は DB に左右されない(1 フレームも減らない)
        assert stats.frames_in == stats.frames_out + stats.frames_dropped
        ws = writer.stats()
        assert ws.queued <= 300 + AUX_QUEUE_MAX  # 保存待ちは上限を超えない(フローは 300 行。アラートなどは別の小さな上限)
        assert ws.down and ws.dropped_flows > 0  # 溢れたぶんは数えられている
        issues = {i.code for i in mon.view().health.issues}
        assert "storage_down" in issues  # 健全性に出ている
    finally:
        writer.close(1.0)


def test_a_slow_consumer_under_a_flood_drops_by_bytes_counts_it_and_shows_it_in_health() -> None:
    limit = 400 * 1024
    mon, writer, stats, _ = run_live_like("tls_flood", 30_000, queue_bytes=limit, sink_delay_s=0.002)
    try:
        assert stats.frames_dropped > 0 and stats.frames_in == 30_000
        assert stats.frames_in == stats.frames_out + stats.frames_dropped  # 数が合う
        assert stats.queue_bytes_peak <= max(limit, batch_cost(_one_batch()))  # 空のキューには、上限より大きい 1 バッチも入る
        assert stats.queue_bytes == 0
        v = mon.view()
        assert v.pipeline.frames_dropped == stats.frames_dropped
        assert v.health.level != HealthLevel.OK  # 取りこぼしが、健全性に出ている
    finally:
        writer.close(1.0)


def _one_batch():
    frames = tuple(SCENARIOS["tls_flood"](256, pps=2000))
    from netsentinel.core.models import FrameBatch
    return FrameBatch(batch_seq=1, kernel_drops=0, agent_drops=0, frames=frames)


def test_garbage_frames_never_raise_and_are_all_counted() -> None:
    """攻撃者が作れる入力: 乱数・途中で切れたフレーム・本物のフレームの 1 バイト書き換え。解析器の内部エラーは 0、数は合う。"""
    rnd = random.Random(23)
    real = list(SCENARIOS["saturate"](6000, pps=2000))
    frames: list[RawFrame] = []
    for i, f in enumerate(real):
        kind = i % 4
        if kind == 0:
            data = bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(0, 200)))
        elif kind == 1:
            data = f.data[: rnd.randrange(0, len(f.data) + 1)]
        elif kind == 2:
            b = bytearray(f.data)
            if b:
                b[rnd.randrange(len(b))] = rnd.getrandbits(8)
            data = bytes(b)
        else:
            data = f.data
        frames.append(RawFrame(ts_ns=f.ts_ns, data=data, wire_len=max(len(data), f.wire_len), cap_len=len(data), ifindex=2, link_type=LinkType.ETHERNET, direction=Direction.OTHER, iface="eth0"))
    mon = Monitor("garbage", wall_clock=False, detect_config=DetectConfig())
    pipeline = Pipeline(GeneratedSource(iter(frames)), [mon.make_sink()], overflow="block")
    mon.pipeline = pipeline
    stats = pipeline.run()
    a = mon.sink.stats()
    assert a.packets == len(frames) == stats.frames_out and a.internal_errors == 0 and not a.consumer_errors


def wan(count: int, *, pps: int = 20, hosts: int = 800, peers: int = 40, seed: int = 31):
    """内部ホストが外部(198.51.100.0/24)へ、応答のある接続を張る(= 「初めて」の記録になる通信)。多数のホスト × 少数の相手。"""
    from netsentinel.loadtest.frames import ACK, FIN, PSH, SYN, ip4, tcp_frame
    from netsentinel.loadtest.scenarios import _clock, _frame
    rnd, tick = random.Random(seed), _clock(1_700_000_000 * 1_000_000_000, pps)
    n = 0
    while count > 0:
        c, s = ip4(0x0A000000 + 1 + rnd.randrange(hosts)), ip4(0xC6336400 + 1 + rnd.randrange(peers))
        cp, sp = 1024 + n % 60000, rnd.choice((80, 443))
        n += 1
        for data in (tcp_frame(c, s, cp, sp, SYN), tcp_frame(s, c, sp, cp, SYN | ACK), tcp_frame(c, s, cp, sp, ACK),
                     tcp_frame(c, s, cp, sp, PSH | ACK, b"x" * 100), tcp_frame(c, s, cp, sp, FIN | ACK), tcp_frame(s, c, sp, cp, FIN | ACK)):
            if count <= 0:
                return
            yield _frame(tick(), data)
            count -= 1


def _sqlite_service(tmp_path: Path, name: str, count: int, pps: int) -> _SyntheticService:
    frames = wan(count, pps=pps) if name == "wan" else SCENARIOS[name](count, pps=pps)
    base = AppConfig(storage=StorageSection(backend="sqlite", flush_interval_s=0.05), logging=QUIET, service=ServiceSection(shutdown_timeout_s=20))
    cfg = service_config(base, tmp_path, api=False)
    stub = tmp_path / "stub.pcapng"
    stub.touch()
    return _SyntheticService(cfg, GeneratedSource(frames), pcap=stub, install_signals=False, euid=lambda: 1000)


def test_a_restart_at_scale_keeps_every_history_row_and_rewrites_nothing(tmp_path: Path) -> None:
    """多数のホスト・相手を覚えたあとの再起動: 記録は全部読み戻され、同じ通信で書き直しも「初めて」の増加も起きない。"""
    first = _sqlite_service(tmp_path, "wan", 30_000, pps=20)
    assert first.run() == 0
    repo = SqlRepository(SqliteConnector(first.cfg.storage.path))
    repo.migrate()
    rows = {(r.host, r.kind, r.value): (r.first_ns, r.last_ns) for r in repo.query_seen(1_000_000)}
    assert len(rows) > 800  # 800 台の内部ホストそれぞれの「ホスト」「相手」「ポート」の記録(多数)
    assert first.writer.stats().lost == 0

    second = _sqlite_service(tmp_path, "wan", 30_000, pps=20)
    assert second.run() == 0
    again = {(r.host, r.kind, r.value): (r.first_ns, r.last_ns) for r in repo.query_seen(1_000_000)}
    assert again.keys() == rows.keys()  # 増えもしない・消えもしない
    assert all(again[k][0] == v[0] for k, v in rows.items())  # 最初に見た時刻は動かない(「初めて」のやり直しにならない)
    h = second.monitor.detect.history
    assert len(h.seen) == len(rows)
    repo.close()


def test_two_runs_share_one_database_without_losing_flows(tmp_path: Path) -> None:
    a = _sqlite_service(tmp_path, "churn", 8_000, pps=2000)
    assert a.run() == 0
    n1 = len(SqlRepository(SqliteConnector(a.cfg.storage.path)).query_flows(FlowQuery(limit=10_000)))
    b = _sqlite_service(tmp_path, "churn", 8_000, pps=2000)
    assert b.run() == 0
    repo = SqlRepository(SqliteConnector(b.cfg.storage.path))
    assert len(repo.query_flows(FlowQuery(limit=10_000))) > n1  # 2 回ぶんが溜まる(1 回目は消えない)
