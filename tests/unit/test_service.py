"""`netsentinel run`(Service)を、pcap の取り込みと、実際の agent(IPC)の両方で通す。DB は SQLite(実物)とメモリ。"""

from __future__ import annotations

import os
import signal
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import fake_interfaces, wait_for
from fake_engine import FakeEngine
from test_live import EXPECTED, frame, sample_frames
from test_storage_writer import ScriptedRepo

import analysis_builders as ab
from netsentinel.analysis import AnalysisSink
from netsentinel.cli import netsentinel as entry
from netsentinel.cli import service_cmd
from netsentinel.config import AgentSection, AppConfig, LoggingSection, ServiceSection, StorageSection
from netsentinel.core.errors import ConfigError, StorageError
from netsentinel.core.models import Direction, FlowQuery
from netsentinel.flow import FlowTable
from netsentinel.ipc.server import AgentServer
from netsentinel.pcap import PcapFileSource, PcapNgWriter
from netsentinel.pipeline import Pipeline
from netsentinel.service import Service
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector

QUIET = LoggingSection(level="ERROR")


@pytest.fixture
def pcap(tmp_path: Path) -> Path:
    path = tmp_path / "t.pcapng"
    with PcapNgWriter(path) as w:
        for f in sample_frames():
            w.write(f)
    return path


def oracle_flows(pcap: Path):
    """サービスを通さず、同じ pcap を FlowTable に直接流して得た記録(独立した基準)。"""
    got = []

    class Collect:
        def on_flow(self, record) -> None:
            got.append(record)

        def close(self) -> None:
            pass

    table = FlowTable([Collect()])
    from netsentinel.analysis import AnalysisSink as A

    Pipeline(PcapFileSource(pcap), [A([table])], overflow="block").run()
    table.close()
    return sorted(got, key=lambda r: (r.flow_id, r.segment))


def sqlite_cfg(tmp_path: Path, **storage) -> tuple[AppConfig, Path]:
    db = tmp_path / "ns.db"
    return AppConfig(logging=QUIET, storage=StorageSection(backend="sqlite", path=str(db), flush_interval_s=0.05, **storage)), db


def read_db(db: Path) -> SqlRepository:
    repo = SqlRepository(SqliteConnector(db))
    repo.migrate()
    return repo


# ---------------------------------------------------------------- pcap の取り込み
def test_pcap_import_stores_exactly_what_the_flow_table_produces(pcap, tmp_path) -> None:
    cfg, db = sqlite_cfg(tmp_path)
    assert Service(cfg, pcap=pcap, install_signals=False).run() == 0
    repo = read_db(db)
    stored = sorted(repo.query_flows(FlowQuery(limit=10_000)), key=lambda r: (r.flow_id, r.segment))
    assert stored == oracle_flows(pcap) and len(stored) > 0
    traffic = repo.query_traffic(0, 10**12)
    assert sum(p.counters.packets for p in traffic) == EXPECTED  # 保存則: 入れたパケットは、1 つも欠けず・重ならず保存された
    run = repo.runs()[0]
    assert run.ended_ns is not None and run.end_reason == "exhausted" and run.iface == "t.pcapng" and run.meta["mode"] == "pcap"
    assert repo.counts().runs == 1


def test_run_with_memory_repository_injected(pcap) -> None:
    repo = MemoryRepository()
    cfg = AppConfig(logging=QUIET, storage=StorageSection(backend="memory", flush_interval_s=0.05))
    svc = Service(cfg, repo=repo, pcap=pcap, install_signals=False)
    assert svc.run() == 0 and svc.exit_reason == "exhausted"
    assert repo.counts().flows == len(oracle_flows(pcap)) and repo.runs()[0].end_reason == "exhausted"
    assert svc.writer.stats().lost == 0 and svc.writer.stats().queued == 0


def test_storage_none_runs_without_a_database(pcap, tmp_path) -> None:
    svc = Service(AppConfig(logging=QUIET), pcap=pcap, install_signals=False)
    assert svc.run() == 0 and svc.writer is None and svc.repo is None
    assert svc.monitor.traffic.totals().packets == EXPECTED  # 統計は普通に動く


def test_store_flags_select_what_is_saved(pcap, tmp_path) -> None:
    cfg, db = sqlite_cfg(tmp_path, store_flows=False, store_events=False)
    Service(cfg, pcap=pcap, install_signals=False).run()
    c = read_db(db).counts()
    assert c.flows == 0 and c.traffic_minutes > 0 and c.events == 0
    cfg, db = sqlite_cfg(tmp_path, store_traffic=False)
    db.unlink()
    Service(cfg, pcap=pcap, install_signals=False).run()
    c = read_db(db).counts()
    assert c.flows > 0 and c.traffic_minutes == 0


def test_two_runs_accumulate_traffic_and_keep_runs_separate(pcap, tmp_path) -> None:
    cfg, db = sqlite_cfg(tmp_path)
    Service(cfg, pcap=pcap, install_signals=False).run()
    Service(cfg, pcap=pcap, install_signals=False).run()
    repo = read_db(db)
    assert sum(p.counters.packets for p in repo.query_traffic(0, 10**12)) == 2 * EXPECTED  # 同じ分が、加算された
    assert repo.counts().runs == 2 and repo.counts().flows == 2 * len(oracle_flows(pcap))  # run ごとに別の記録


def test_unclean_previous_run_is_marked_on_start(pcap, tmp_path) -> None:
    cfg, db = sqlite_cfg(tmp_path)
    repo = read_db(db)
    crashed = repo.start_run(1)  # 終了が記録されないまま残った run
    Service(cfg, pcap=pcap, install_signals=False).run()
    runs = {r.run_id: r for r in repo.runs()}
    assert runs[crashed].end_reason == "unclean" and runs[crashed + 1].end_reason == "exhausted"


# ---------------------------------------------------------------- DB の障害
def test_database_down_at_startup_does_not_stop_monitoring_and_saves_later(pcap) -> None:
    repo = ScriptedRepo()
    fails = {"n": 2}
    orig = repo.migrate

    def flaky_migrate():
        if fails["n"] > 0:
            fails["n"] -= 1
            raise StorageError("connection refused", retryable=True)
        return orig()

    repo.migrate = flaky_migrate  # type: ignore[method-assign]
    cfg = AppConfig(logging=QUIET, storage=StorageSection(backend="memory", flush_interval_s=0.05), service=ServiceSection(shutdown_timeout_s=20))
    svc = Service(cfg, repo=repo, pcap=pcap, install_signals=False)
    assert svc.run() == 0  # 取り込みは最後まで動いた
    assert svc.monitor.traffic.totals().packets == EXPECTED
    assert repo.counts().flows == len(oracle_flows(pcap))  # DB が戻ってから、溜めていた分が保存された(終了時の書き切り)
    assert repo.runs()[0].end_reason == "exhausted"


def test_non_retryable_storage_error_at_startup_refuses_to_start(pcap, tmp_path) -> None:
    cfg, db = sqlite_cfg(tmp_path)
    repo = read_db(db)
    with repo._lock:  # noqa: SLF001
        repo._connection().execute("INSERT INTO schema_migrations VALUES (99, 'future', 'x', 0)")  # noqa: SLF001
    svc = Service(cfg, pcap=pcap, install_signals=False)
    with pytest.raises(StorageError, match="新しい"):
        svc.run()
    assert svc.pipeline is None  # 取り込みは始めていない


def test_database_failing_during_the_run_is_visible_in_health_and_never_blocks_analysis(pcap) -> None:
    repo = ScriptedRepo()
    repo.retryable_failures = 10**9
    cfg = AppConfig(logging=QUIET, storage=StorageSection(backend="memory", flush_interval_s=0.05), service=ServiceSection(shutdown_timeout_s=0.5))
    svc = Service(cfg, repo=repo, pcap=pcap, install_signals=False)
    t0 = time.monotonic()
    assert svc.run() == 1  # pcap の再生は、保存できなかった記録があれば失敗として返す
    assert time.monotonic() - t0 < 10
    assert svc.monitor.traffic.totals().packets == EXPECTED  # 解析は DB に左右されない
    s = svc.writer.stats()
    assert s.lost_on_close > 0 and s.lost > 0  # 保存できなかった分は、数えられている


# ---------------------------------------------------------------- 設定の誤り(待っても直らない)→ 78
def write_cfg(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "ns.toml"
    p.write_text(text)
    return p


def test_run_main_pcap_import_via_toml_and_cli_dispatch(pcap, tmp_path, capsys) -> None:
    db = tmp_path / "d.db"
    cfg = write_cfg(tmp_path, f'[storage]\nbackend = "sqlite"\npath = "{db}"\nflush_interval_s = 0.05\n[logging]\nlevel = "ERROR"\n')
    assert entry.main(["run", "-c", str(cfg), "--pcap", str(pcap)]) == 0
    assert read_db(db).counts().flows == len(oracle_flows(pcap))


@pytest.mark.parametrize(("toml", "needle"), [
    ('[storage]\nbackendd = "x"\n', "backendd"),
    ('[storage]\nbackend = "mysql"\n', "backend"),
    ('[agent]\nsnaplen = 3\n', "snaplen"),
])
def test_config_errors_exit_78_with_the_reason(tmp_path, capsys, toml, needle) -> None:
    code = service_cmd.run_main(["-c", str(write_cfg(tmp_path, toml))], env={})
    err = capsys.readouterr().err
    assert code == 78 and needle in err and "Traceback" not in err


def test_missing_iface_exits_78(tmp_path, capsys) -> None:
    assert service_cmd.run_main(["-c", str(write_cfg(tmp_path, ""))], env={}) == 78
    assert "iface" in capsys.readouterr().err


def test_missing_pcap_and_missing_config_file(tmp_path, capsys) -> None:
    assert service_cmd.run_main(["-c", str(write_cfg(tmp_path, "")), "--pcap", str(tmp_path / "none.pcap")], env={}) == 78
    assert service_cmd.run_main(["-c", str(tmp_path / "nope.toml")], env={}) == 78
    assert "Traceback" not in capsys.readouterr().err


def test_newer_schema_exits_78_not_restart_loop(pcap, tmp_path, capsys) -> None:
    db = tmp_path / "n.db"
    repo = read_db(db)
    with repo._lock:  # noqa: SLF001
        repo._connection().execute("INSERT INTO schema_migrations VALUES (50, 'future', 'x', 0)")  # noqa: SLF001
    cfg = write_cfg(tmp_path, f'[storage]\nbackend = "sqlite"\npath = "{db}"\n[logging]\nlevel = "ERROR"\n')
    assert service_cmd.run_main(["-c", str(cfg), "--pcap", str(pcap)], env={}) == 78
    assert "新しい" in capsys.readouterr().err


def test_postgres_without_dsn_exits_78_and_never_prints_a_secret(pcap, tmp_path, capsys) -> None:
    cfg = write_cfg(tmp_path, '[storage]\nbackend = "postgres"\n[logging]\nlevel = "ERROR"\n')
    assert service_cmd.run_main(["-c", str(cfg), "--pcap", str(pcap)], env={}) == 78
    assert "NETSENTINEL_DSN" in capsys.readouterr().err
    cfg = write_cfg(tmp_path, '[storage]\nbackend = "postgres"\n[logging]\nlevel = "ERROR"\n')
    code = service_cmd.run_main(["-c", str(cfg), "--pcap", str(pcap)], env={"NETSENTINEL_DSN": "postgresql://u:topsecretpw@127.0.0.1:1/db"})
    err = capsys.readouterr().err
    assert "topsecretpw" not in err and code in (1, 78)  # psycopg が無い / 接続できない、のどちらでも、秘密は出ない


def test_agent_rejection_exits_78(make_env, tmp_path, capsys) -> None:
    env = make_env(connect=False)
    cfg = write_cfg(tmp_path, f'[agent]\nrun_dir = "{env.run_dir}"\nuids = [{os.geteuid()}]\niface = "other0"\n[logging]\nlevel = "ERROR"\n')
    assert service_cmd.run_main(["-c", str(cfg)], env={}) == 78
    assert "not_allowed" in capsys.readouterr().err


# ---------------------------------------------------------------- 実際の agent
def agent_cfg(env, tmp_path: Path | None, **over) -> AppConfig:
    storage = StorageSection(backend="sqlite", path=str(tmp_path / "live.db"), flush_interval_s=0.05) if tmp_path else StorageSection()
    return AppConfig(
        agent=AgentSection(run_dir=env.run_dir, uids=(os.geteuid(),), iface="fake0", reconnect_initial_s=0.05, reconnect_max_s=0.2),
        logging=QUIET, storage=storage, service=ServiceSection(tick_interval_s=0.1, shutdown_timeout_s=10), **over)


def live_frames(n: int, start: int = 0):
    now = time.time()
    return [frame(now + (start + i) * 1e-6, ab.tcp4_frame(b"y" * 100, flags=0x10, sport=50000 + i % 3, dport=443),
                  Direction.OUT if i % 2 else Direction.IN, ifindex=1) for i in range(n)]


def start_service(svc: Service) -> tuple[threading.Thread, list]:
    result: list = []

    def target() -> None:
        try:
            result.append(svc.run())
        except BaseException as exc:  # noqa: BLE001
            result.append(exc)

    t = threading.Thread(target=target)
    t.start()
    assert svc.started.wait(10)
    return t, result


def test_live_service_with_agent_saves_flows_and_stops_cleanly(make_env, tmp_path) -> None:
    env = make_env(engines=[FakeEngine(live_frames(600))], connect=False)
    svc = Service(agent_cfg(env, tmp_path), install_signals=False)
    t, result = start_service(svc)
    assert wait_for(lambda: svc.monitor.traffic.totals().packets == 600, timeout=10)
    svc.request_stop()
    t.join(15)
    assert result == [0] and svc.exit_reason == "stopped"
    repo = read_db(tmp_path / "live.db")
    flows = repo.query_flows(FlowQuery(limit=100))
    assert sum(f.packets for f in flows) == 600 and len(flows) == 3  # 3 つのフロー(ポート違い)に、600 パケットが全部入っている
    assert sum(p.counters.packets for p in repo.query_traffic(0, 10**12)) == 600
    run = repo.runs()[0]
    assert run.end_reason == "stopped" and run.ended_ns is not None and run.iface == "fake0"
    assert wait_for(lambda: env.server is not None)


def test_agent_restart_is_survived_and_recorded_as_health_events(make_env, tmp_path) -> None:
    env = make_env(engines=[FakeEngine(live_frames(100))], connect=False)
    svc = Service(agent_cfg(env, tmp_path), install_signals=False)
    t, result = start_service(svc)
    assert wait_for(lambda: svc.monitor.traffic.totals().packets == 100, timeout=10)
    env.server.close()  # agent が落ちた
    assert wait_for(lambda: not svc.source.connected, timeout=10)
    assert wait_for(lambda: "capture_down" in svc.recorder.active, timeout=10)  # 健全性が「見えていない」と判定してから、agent を戻す
    server2 = AgentServer(env.config, engine_factory=lambda *a: FakeEngine(live_frames(50, start=1000)), interface_lister=fake_interfaces)
    server2.start()  # agent が戻った
    try:
        assert wait_for(lambda: svc.monitor.traffic.totals().packets == 150, timeout=15)  # 再接続して、新しい分も数えた
        assert svc.source.stats().reconnects == 1
        assert svc.source.connected
        time.sleep(0.5)  # 数 tick ぶん待って、「回復」が判定・記録されるのを待つ
        svc.request_stop()
        t.join(15)
    finally:
        server2.close()
    assert result == [0]
    repo = read_db(tmp_path / "live.db")
    events = repo.query_events(0, 100)
    codes = [(e.code, e.level) for e in events]
    assert ("capture_down", 2) in codes  # 見えていなかった区間が、記録に残っている
    assert ("capture_down", 0) in codes  # 回復も
    assert any(c == "agent_reconnected" for c, _ in codes)
    assert all(e.ts_ns > 10**18 for e in events)  # 流れているときは壁時計の時刻(パケット時刻でも 0 でもない)
    down = next(e for e in events if e.code == "capture_down" and e.level == 2)
    up = next(e for e in events if e.code == "capture_down" and e.level == 0)
    assert up.ts_ns >= down.ts_ns
    assert sum(p.counters.packets for p in repo.query_traffic(0, 10**12)) == 150


def test_service_starts_before_the_agent_and_picks_it_up_later(make_env, run_dir, tmp_path) -> None:
    cfg = AppConfig(agent=AgentSection(run_dir=run_dir, uids=(os.geteuid(),), iface="fake0", reconnect_initial_s=0.05, reconnect_max_s=0.2),
                    logging=QUIET, service=ServiceSection(tick_interval_s=0.1))
    svc = Service(cfg, install_signals=False)
    t, result = start_service(svc)  # agent はまだ居ない
    time.sleep(0.5)
    assert not svc.source.connected and svc.monitor.traffic.totals().packets == 0
    make_env(engines=[FakeEngine(live_frames(40))], connect=False)  # あとから agent が起動
    assert wait_for(lambda: svc.monitor.traffic.totals().packets == 40, timeout=10)
    svc.request_stop()
    t.join(15)
    assert result == [0]


def test_duration_stops_the_service(make_env) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    t0 = time.monotonic()
    svc = Service(agent_cfg(env, None), duration=0.6, install_signals=False)
    assert svc.run() == 0 and 0.5 <= time.monotonic() - t0 < 10


def test_sigterm_stops_cleanly_and_restores_handlers(make_env, tmp_path) -> None:
    before = signal.getsignal(signal.SIGTERM)
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    threading.Timer(0.6, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    svc = Service(agent_cfg(env, tmp_path))
    assert svc.run() == 0 and svc.exit_reason == "stopped"
    assert signal.getsignal(signal.SIGTERM) == before
    assert read_db(tmp_path / "live.db").runs()[0].end_reason == "stopped"


def test_periodic_stats_are_logged_and_health_warnings_surface(make_env, caplog) -> None:
    import logging as pylog

    env = make_env(engines=[FakeEngine(live_frames(200))], connect=False)
    cfg = replace(agent_cfg(env, None), logging=LoggingSection(level="INFO", stats_interval_s=0.2))
    logger = pylog.getLogger("netsentinel.service")
    logger.propagate = True
    with caplog.at_level(pylog.INFO, logger="netsentinel.service"):
        Service(cfg, duration=1.0, install_signals=False).run()
    msgs = [r.getMessage() for r in caplog.records]
    assert any("稼働中: パケット" in m for m in msgs) and any("終了しました(理由: stopped)" in m for m in msgs)
    assert any("取り込みを開始しました" in m for m in msgs)


def test_service_rejects_bad_arguments() -> None:
    with pytest.raises(ValueError):
        Service(AppConfig(), speed=2.0)
    with pytest.raises(ValueError):
        Service(AppConfig(), pcap=Path("x"), duration=0)
    with pytest.raises(ConfigError):
        Service(AppConfig()).run()  # iface も pcap も無い


def test_analysis_failure_is_reported_in_health_but_the_service_keeps_running(pcap, monkeypatch) -> None:
    orig = AnalysisSink.handle
    calls = {"n": 0}

    def flaky(self, batch):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        return orig(self, batch)

    monkeypatch.setattr(AnalysisSink, "handle", flaky)
    svc = Service(AppConfig(logging=QUIET), pcap=pcap, install_signals=False)
    assert svc.run() == 0
    assert svc.pipeline.stats().sink_errors  # 失敗は数えられ、他のバッチは処理された
    assert svc.monitor.traffic.totals().packets > 0


# ---------------------------------------------------------------- 履歴(「初めて」の記録・1 時間の要約。Step 18)
@pytest.fixture
def wan_pcap(tmp_path: Path) -> Path:
    """内部(10.0.0.5)が外部(198.51.100.7)へ接続して、応答がある通信(= 「初めて」の記録になる)。"""
    def pkt(t: float, src: str, dst: str, sport: int, dport: int, flags: int, d: Direction):
        return frame(t, ab.ethernet(ab.ipv4(6, ab.tcp(sport, dport, flags=flags, src_ip=ab.ipaddress.ip_address(src).packed,
                                                       dst_ip=ab.ipaddress.ip_address(dst).packed), src, dst), 0x0800), d)

    path = tmp_path / "wan.pcapng"
    with PcapNgWriter(path) as w:
        for i in range(5):
            t = T0_WAN + i
            w.write(pkt(t, "10.0.0.5", "198.51.100.7", 40000 + i, 443, 0x02, Direction.OUT))
            w.write(pkt(t + 0.01, "198.51.100.7", "10.0.0.5", 443, 40000 + i, 0x12, Direction.IN))
            w.write(pkt(t + 0.02, "10.0.0.5", "198.51.100.7", 40000 + i, 443, 0x10, Direction.OUT))
    return path


T0_WAN = 1_700_000_000.0


def test_history_is_saved_at_shutdown_and_loaded_by_the_next_run(wan_pcap) -> None:
    repo = MemoryRepository()
    cfg = AppConfig(logging=QUIET, storage=StorageSection(backend="memory", flush_interval_s=0.05))
    svc = Service(cfg, repo=repo, pcap=wan_pcap, install_signals=False)
    assert svc.run() == 0
    first = {(r.host, r.kind, r.value): r for r in repo.query_seen(10_000)}
    assert ("10.0.0.5", "peer", "198.51.100.7") in first and ("10.0.0.5", "port", "443/tcp") in first and ("10.0.0.5", "host", "") in first
    assert repo.counts().host_hours == 1 and svc.writer.stats().written_history > 0 and svc.writer.stats().lost == 0  # 終了時に確定して保存される
    svc2 = Service(cfg, repo=repo, pcap=wan_pcap, install_signals=False)
    assert svc2.run() == 0
    assert {(r.host, r.kind, r.value): r for r in repo.query_seen(10_000)} == first  # 同じ通信で、記録(first_ns も)は動かない
    h = svc2.monitor.detect.history
    assert len(h.seen) == len(first) and h.seen.pending() == 0  # 読み込んだ記録は、保存済みとして扱われる(書き直しの行が出ない)


def test_store_history_false_saves_nothing_and_does_not_break(wan_pcap) -> None:
    repo = MemoryRepository()
    cfg = AppConfig(logging=QUIET, storage=StorageSection(backend="memory", flush_interval_s=0.05, store_history=False))
    assert Service(cfg, repo=repo, pcap=wan_pcap, install_signals=False).run() == 0
    assert repo.counts().seen == 0 and repo.counts().host_hours == 0


def test_a_database_that_cannot_be_read_for_history_starts_from_empty(wan_pcap, monkeypatch) -> None:
    repo = MemoryRepository()
    cfg = AppConfig(logging=QUIET, storage=StorageSection(backend="memory", flush_interval_s=0.05))
    monkeypatch.setattr(repo, "query_seen", lambda limit: (_ for _ in ()).throw(StorageError("boom", retryable=True)))
    svc = Service(cfg, repo=repo, pcap=wan_pcap, install_signals=False)
    assert svc.run() == 0 and repo.counts().seen > 0  # 読めなくても、取り込みと保存は続く
