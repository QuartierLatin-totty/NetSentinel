"""サービスの部品: sd_notify / 健全性イベント / 健全性への追加項目 / db・config コマンド。"""

from __future__ import annotations

import io
import json
import os
import socket
from pathlib import Path

import pytest
from storage_helpers import NS, T0, mkcounters, mkflow
from test_live import sample_frames

from netsentinel.cli import service_cmd
from netsentinel.cli.service_cmd import fmt_bytes, fmt_time, format_flow, parse_when
from netsentinel.core.models import HealthEvent, HealthIssue, HealthLevel, HealthReport, TrafficRow
from netsentinel.pcap import PcapNgWriter
from netsentinel.service.events import HealthEventRecorder
from netsentinel.service.systemd import Notifier, clean_status, sd_notify, watchdog_interval_s
from netsentinel.stats import HealthConfig, HealthMonitor, HealthSample
from netsentinel.storage import SqlRepository, SqliteConnector

W, C, OK = HealthLevel.WARN, HealthLevel.CRITICAL, HealthLevel.OK


# ---------------------------------------------------------------- sd_notify
@pytest.fixture
def notify_socket(tmp_path):
    path = str(tmp_path / "notify.sock")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.bind(path)
    s.settimeout(2)
    yield path, s
    s.close()


def test_sd_notify_sends_the_datagram(notify_socket) -> None:
    path, s = notify_socket
    assert sd_notify("READY=1\nSTATUS=ok", {"NOTIFY_SOCKET": path}) is True
    assert s.recv(1024) == b"READY=1\nSTATUS=ok"


def test_sd_notify_abstract_socket() -> None:
    name = "\0netsentinel-test-" + str(os.getpid())
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.bind(name)
    s.settimeout(2)
    try:
        assert sd_notify("WATCHDOG=1", {"NOTIFY_SOCKET": "@" + name[1:]}) is True
        assert s.recv(100) == b"WATCHDOG=1"
    finally:
        s.close()


@pytest.mark.parametrize("env", [{}, {"NOTIFY_SOCKET": ""}, {"NOTIFY_SOCKET": "relative/path"}, {"NOTIFY_SOCKET": "/nonexistent/dir/sock"}])
def test_sd_notify_is_silent_when_unavailable(env) -> None:
    assert sd_notify("READY=1", env) is False  # 例外にしない(端末で直接起動したとき)


def test_watchdog_interval_is_half_the_configured_usec() -> None:
    assert watchdog_interval_s({"WATCHDOG_USEC": "10000000"}) == 5.0
    assert watchdog_interval_s({}) is None and watchdog_interval_s({"WATCHDOG_USEC": "0"}) is None
    assert watchdog_interval_s({"WATCHDOG_USEC": "abc"}) is None and watchdog_interval_s({"WATCHDOG_USEC": "-5"}) is None
    assert watchdog_interval_s({"WATCHDOG_USEC": "2000000", "WATCHDOG_PID": "123"}, pid=123) == 1.0
    assert watchdog_interval_s({"WATCHDOG_USEC": "2000000", "WATCHDOG_PID": "124"}, pid=123) is None  # 別のプロセス宛て


def test_clean_status_removes_newlines_and_control_characters() -> None:
    assert clean_status("a\nREADY=1\r\x00b\x1b[31m") == "a READY=1  b [31m"  # 改行で別の項目を注入できない
    assert len(clean_status("x" * 1000)) == 200


def test_notifier_sends_ready_status_watchdog_stopping(notify_socket) -> None:
    path, s = notify_socket
    now = [100.0]
    n = Notifier(True, {"NOTIFY_SOCKET": path, "WATCHDOG_USEC": "4000000"}, clock=lambda: now[0])
    assert n.ready("監視中") and s.recv(1024) == "READY=1\nSTATUS=監視中".encode()
    assert n.status("a\nb") and s.recv(1024) == b"STATUS=a b"
    assert n.watchdog() and s.recv(1024) == b"WATCHDOG=1"
    now[0] += 1.9
    assert n.watchdog() is False  # 間隔(2 秒)に満たない
    now[0] += 0.2
    assert n.watchdog() and s.recv(1024) == b"WATCHDOG=1"
    assert n.stopping() and s.recv(1024) == b"STOPPING=1"


def test_notifier_disabled_or_without_socket_does_nothing() -> None:
    assert Notifier(False, {"NOTIFY_SOCKET": "/x"}).ready() is False
    n = Notifier(True, {})
    assert not n.enabled and n.ready() is False and n.watchdog() is False and n.sent == []


def test_notifier_without_watchdog_never_pings(notify_socket) -> None:
    path, _ = notify_socket
    assert Notifier(True, {"NOTIFY_SOCKET": path}).watchdog() is False


# ---------------------------------------------------------------- 健全性イベント
def report(*issues: HealthIssue) -> HealthReport:
    return HealthReport(level=max((i.level for i in issues), default=OK), issues=tuple(issues))


def test_events_only_on_change_not_every_tick() -> None:
    got: list[HealthEvent] = []
    rec = HealthEventRecorder(got.append)
    drops_w = HealthIssue(W, "drops", "取りこぼし 5 件")
    assert rec.update(report(), 1) == 0 and got == []  # 正常なら何も出さない
    assert rec.update(report(drops_w), 2) == 1 and (got[0].ts_ns, got[0].level, got[0].code) == (2, 1, "drops")
    assert rec.update(report(HealthIssue(W, "drops", "取りこぼし 9 件")), 3) == 0  # 同じレベルのまま(文言だけ変化)は出さない
    assert rec.update(report(HealthIssue(C, "drops", "取りこぼし 900 件")), 4) == 1 and got[1].level == 2  # 悪化
    assert rec.update(report(HealthIssue(W, "drops", "x")), 5) == 1 and got[2].level == 1  # 改善(まだ続いている)
    assert rec.update(report(), 6) == 1 and (got[3].level, got[3].code) == (0, "drops") and "回復" in got[3].message
    assert rec.update(report(), 7) == 0 and rec.active == {}


def test_events_track_codes_independently() -> None:
    got: list[HealthEvent] = []
    rec = HealthEventRecorder(got.append)
    a, b = HealthIssue(W, "a", "A"), HealthIssue(C, "b", "B")
    assert rec.update(report(a, b), 1) == 2
    assert rec.update(report(b), 2) == 1 and (got[-1].code, got[-1].level) == ("a", 0)  # a だけ回復
    assert rec.update(report(a, b), 3) == 1 and got[-1].code == "a"  # a が再発
    assert rec.active == {"a": W, "b": C}


# ---------------------------------------------------------------- 健全性への追加項目
def evaluate(samples: list[tuple[float, HealthSample]], cfg: HealthConfig | None = None) -> HealthReport:
    m = HealthMonitor(cfg or HealthConfig(window_s=30, silence_s=0))
    r = None
    for t, s in samples:
        r = m.evaluate(s, int(t * NS))
    return r


def codes(r: HealthReport) -> set[str]:
    return {i.code for i in r.issues}


def test_reconnect_in_the_window_is_a_warning_then_clears() -> None:
    base = HealthSample(frames_received=10)
    r = evaluate([(0, base), (5, HealthSample(frames_received=20, reconnects=1))])
    assert "agent_reconnected" in codes(r) and r.level == W
    assert "1 回" in next(i.message for i in r.issues if i.code == "agent_reconnected")
    r = evaluate([(0, base), (5, HealthSample(frames_received=20, reconnects=1)), (60, HealthSample(frames_received=900, reconnects=1))])
    assert "agent_reconnected" not in codes(r)  # 窓の外に出たら消える(古い再接続で、いつまでも警告しない)


def test_reconnect_count_from_before_monitoring_started_is_not_a_warning() -> None:
    assert "agent_reconnected" not in codes(evaluate([(0, HealthSample(frames_received=1, reconnects=7))]))


def test_storage_down_only_when_storage_is_enabled() -> None:
    assert "storage_down" in codes(evaluate([(0, HealthSample(storage_enabled=True, storage_down=True))]))
    assert "storage_down" not in codes(evaluate([(0, HealthSample(storage_enabled=False, storage_down=True))]))
    assert "storage_down" not in codes(evaluate([(0, HealthSample(storage_enabled=True, storage_down=False))]))


def test_storage_loss_is_windowed() -> None:
    r = evaluate([(0, HealthSample(storage_lost=100)), (5, HealthSample(storage_lost=130))])
    assert "storage_lost" in codes(r) and "30 件" in next(i.message for i in r.issues if i.code == "storage_lost")
    assert "storage_lost" not in codes(evaluate([(0, HealthSample(storage_lost=100)), (5, HealthSample(storage_lost=100))]))
    assert "storage_lost" not in codes(evaluate([(0, HealthSample(storage_lost=100))]))  # 昔の累計では警告しない


# ---------------------------------------------------------------- 時刻・表示
def test_parse_when() -> None:
    now = 1_700_000_000 * NS
    assert parse_when("90s", now) == now - 90 * NS and parse_when("30m", now) == now - 1800 * NS
    assert parse_when("2h", now) == now - 7200 * NS and parse_when("7d", now) == now - 7 * 86400 * NS
    assert parse_when("1.5h", now) == now - 5400 * NS
    assert parse_when("1700000000", now) == now and parse_when("1700000000.5", now) == now + NS // 2
    assert parse_when("2023-11-14T22:13:20Z", now) == now
    assert parse_when("2023-11-14T22:13:20", now) == now  # タイムゾーンなしは UTC
    assert parse_when("2023-11-15T07:13:20+09:00", now) == now
    for bad in ("", "yesterday", "5x", "-5m", "2023-13-45"):
        with pytest.raises(ValueError):
            parse_when(bad, now)


def test_formatters() -> None:
    assert fmt_time(1_700_000_000_123_000_000) == "2023-11-14T22:13:20.123Z"
    assert fmt_time(10**30).startswith("?")  # 範囲外でも例外にしない
    assert fmt_bytes(0) == "0 B" and fmt_bytes(1023) == "1023 B" and fmt_bytes(1024) == "1.0 KiB" and fmt_bytes(5 * 1024**3) == "5.0 GiB"
    line = format_flow(mkflow(3))
    assert "TCP" in line and "10.0.0.3:40003 -> 93.184.216.34:443" in line and "CLOSED" in line


# ---------------------------------------------------------------- config コマンド
def cfg_file(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "c.toml"
    p.write_text(text)
    return p


def run_cfg(argv, env=None):
    out = io.StringIO()
    code = service_cmd.config_main(argv, env={} if env is None else env, out=out)
    return code, out.getvalue()


def test_config_example_is_valid_and_loads() -> None:
    from netsentinel.config import parse_config

    code, text = run_cfg(["example"])
    assert code == 0 and "[storage]" in text
    parse_config(text)  # 例そのものが、検査を通る


def test_config_check_ok_and_warnings(tmp_path) -> None:
    code, out = run_cfg(["check", "-c", str(cfg_file(tmp_path, '[agent]\niface = "eth0"\n[storage]\nbackend = "sqlite"\npath = "%s"\n' % (tmp_path / "x.db")))])
    assert code == 0 and out.startswith("OK:") and "注意" not in out
    code, out = run_cfg(["check", "-c", str(cfg_file(tmp_path, ""))])
    assert code == 0 and "iface が空" in out and "backend = none" in out
    code, out = run_cfg(["check", "-c", str(cfg_file(tmp_path, '[storage]\nbackend = "postgres"\n'))])
    assert code == 0 and "NETSENTINEL_DSN" in out
    code, out = run_cfg(["check", "-c", str(cfg_file(tmp_path, '[storage]\nbackend = "sqlite"\npath = "/no/such/dir/x.db"\n'))])
    assert "親ディレクトリ" in out


def test_config_check_ng(tmp_path, capsys) -> None:
    code, _ = run_cfg(["check", "-c", str(cfg_file(tmp_path, "[nosuch]\nx = 1\n"))])
    assert code == 78 and "nosuch" in capsys.readouterr().err
    code, _ = run_cfg(["check", "-c", str(tmp_path / "missing.toml")])
    assert code == 78


def test_config_check_rejects_world_writable_file(tmp_path, capsys) -> None:
    p = cfg_file(tmp_path, "")
    os.chmod(p, 0o666)
    code, _ = run_cfg(["check", "-c", str(p)])
    assert code == 78 and "world-writable" in capsys.readouterr().err


def test_config_show_includes_defaults_as_json(tmp_path) -> None:
    code, out = run_cfg(["show", "-c", str(cfg_file(tmp_path, '[agent]\niface = "lo"\n'))])
    doc = json.loads(out)
    assert code == 0 and doc["agent"]["iface"] == "lo" and doc["storage"]["backend"] == "none" and doc["flow"]["max_flows"] > 0


def test_config_path_from_environment(tmp_path) -> None:
    p = cfg_file(tmp_path, '[agent]\niface = "eth9"\n')
    code, out = run_cfg(["show"], env={"NETSENTINEL_CONFIG": str(p)})
    assert json.loads(out)["agent"]["iface"] == "eth9"


# ---------------------------------------------------------------- db コマンド
@pytest.fixture
def populated_db(tmp_path):
    db = tmp_path / "db.sqlite"
    repo = SqlRepository(SqliteConnector(db))
    repo.migrate()
    run = repo.start_run(T0 - 100 * NS, "eth0")
    repo.end_run(run, T0, "stopped")
    repo.insert_flows(run, [mkflow(i) for i in range(5)] + [mkflow(9, v6=True, proto=17, server_port=53)])
    minute = T0 // NS // 60 * 60
    repo.add_traffic([TrafficRow(minute, mkcounters(1)), TrafficRow(minute + 60, mkcounters(2))])
    repo.insert_events(run, [HealthEvent(T0, 2, "capture_down", "agent 停止\x1b[31m"), HealthEvent(T0 + NS, 0, "capture_down", "回復: capture_down")])
    repo.close()
    cfg = cfg_file(tmp_path, f'[storage]\nbackend = "sqlite"\npath = "{db}"\n')
    return cfg, db


def run_db(argv, cfg, now_ns=T0 + 10 * NS):
    out = io.StringIO()
    code = service_cmd.db_main([argv[0], "-c", str(cfg), *argv[1:]], env={}, out=out, clock_ns=lambda: now_ns)
    return code, out.getvalue()


def test_db_status_and_runs(populated_db) -> None:
    cfg, _ = populated_db
    code, out = run_db(["status"], cfg)
    assert code == 0 and "スキーマ version: 4" in out and "フロー: 6" in out and "通信量(分): 2" in out and "run 1" in out
    code, out = run_db(["runs"], cfg)
    assert code == 0 and "stopped" in out and "eth0" in out


def test_db_flows_filters_and_json(populated_db) -> None:
    cfg, _ = populated_db
    code, out = run_db(["flows", "--since", "1h"], cfg)
    assert code == 0 and len(out.strip().splitlines()) == 6 and out.splitlines()[0].count("->") == 1
    _, out = run_db(["flows", "--addr", "10.0.0.2"], cfg)
    assert len(out.strip().splitlines()) == 1 and "10.0.0.2" in out
    _, out = run_db(["flows", "--port", "53", "--proto", "17"], cfg)
    assert len(out.strip().splitlines()) == 1 and "udp" in out.lower()
    _, out = run_db(["flows", "--limit", "2", "--json"], cfg)
    rows = [json.loads(line) for line in out.strip().splitlines()]
    assert len(rows) == 2 and rows[0]["end_ns"] >= rows[1]["end_ns"] and rows[0]["server_port"] in (53, 443)
    _, out = run_db(["flows", "--since", "1700000001", "--until", "1700000003"], cfg)  # 時刻の範囲(end_ns = T0 + i 秒)
    assert len(out.strip().splitlines()) == 2
    _, out = run_db(["flows", "--since", "1d"], cfg, now_ns=T0 + 10 * 86400 * NS)
    assert out == ""  # 10 日後の「直近 1 日」には、何もない


def test_db_traffic_and_events(populated_db) -> None:
    cfg, _ = populated_db
    code, out = run_db(["traffic", "--since", "1h"], cfg)
    assert code == 0 and len(out.strip().splitlines()) == 2 and "pkts" in out
    _, out = run_db(["traffic", "--since", "1h", "--json"], cfg)
    first = json.loads(out.splitlines()[0])
    assert first["packets"] == mkcounters(1).packets and first["bytes"] == mkcounters(1).bytes
    code, out = run_db(["events", "--since", "1h"], cfg)
    assert code == 0 and "CRIT" in out and "OK" in out and "\x1b" not in out  # 端末の制御文字は、そのまま出さない
    _, out = run_db(["events", "--since", "1h", "--json"], cfg)
    assert json.loads(out.splitlines()[0])["code"] == "capture_down"


def test_db_purge_uses_config_retention_and_overrides(populated_db) -> None:
    cfg, db = populated_db
    far = T0 + 400 * 86400 * NS
    code, out = run_db(["purge", "--flows-days", "30", "--traffic-days", "0", "--events-days", "0"], cfg, now_ns=far)
    assert code == 0 and "フロー 6" in out and "通信量(分) 0" in out
    code, out = run_db(["purge"], cfg, now_ns=far)  # 設定の既定(通信量 365 日・イベント 180 日)
    assert "通信量(分) 2" in out and "イベント 2" in out and "run 1" in out
    _, out = run_db(["status"], cfg)
    assert "フロー: 0" in out and "run: 0" in out


def test_db_migrate_on_a_fresh_database(tmp_path) -> None:
    cfg = cfg_file(tmp_path, f'[storage]\nbackend = "sqlite"\npath = "{tmp_path / "new.db"}"\n')
    code, out = run_db(["migrate"], cfg)
    assert code == 0 and "version 0 → 4" in out
    assert "変更なし" in run_db(["migrate"], cfg)[1]
    assert (os.stat(tmp_path / "new.db").st_mode & 0o077) == 0


def test_db_status_on_an_unmigrated_database_does_not_crash(tmp_path) -> None:
    cfg = cfg_file(tmp_path, f'[storage]\nbackend = "sqlite"\npath = "{tmp_path / "e.db"}"\n')
    code, out = run_db(["status"], cfg)
    assert code == 0 and "version: 0" in out


@pytest.mark.parametrize(("storage", "needle"), [('backend = "none"', "none"), ('backend = "memory"', "memory")])
def test_db_commands_refuse_backends_without_persistence(tmp_path, capsys, storage, needle) -> None:
    code, _ = run_db(["status"], cfg_file(tmp_path, f"[storage]\n{storage}\n"))
    assert code == 78 and needle in capsys.readouterr().err


def test_db_bad_arguments_exit_2(populated_db, capsys) -> None:
    cfg, _ = populated_db
    assert run_db(["flows", "--since", "yesterday"], cfg)[0] == 2
    assert run_db(["flows", "--addr", "not-an-ip"], cfg)[0] == 2
    assert run_db(["flows", "--limit", "0"], cfg)[0] == 2
    assert "Traceback" not in capsys.readouterr().err


def test_db_commands_never_modify_data_except_migrate_and_purge(populated_db) -> None:
    cfg, db = populated_db
    before = os.stat(db).st_size
    for argv in (["status"], ["runs"], ["flows"], ["traffic"], ["events"]):
        run_db(argv, cfg)
    repo = SqlRepository(SqliteConnector(db))
    c = repo.counts()
    assert (c.flows, c.traffic_minutes, c.events) == (6, 2, 2) and os.stat(db).st_size >= before


def test_pcap_roundtrip_helper_used_by_service_tests(tmp_path) -> None:
    path = tmp_path / "x.pcapng"
    with PcapNgWriter(path) as w:
        for f in sample_frames()[:3]:
            w.write(f)
    assert path.stat().st_size > 0


def test_watchdog_boundary_is_inclusive(notify_socket) -> None:
    path, s = notify_socket
    now = [10.0]
    n = Notifier(True, {"NOTIFY_SOCKET": path, "WATCHDOG_USEC": "4000000"}, clock=lambda: now[0])
    assert n.watchdog()
    s.recv(100)
    now[0] += 2.0  # ちょうど間隔(2 秒)
    assert n.watchdog() and s.recv(100) == b"WATCHDOG=1"
