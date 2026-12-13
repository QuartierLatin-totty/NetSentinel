"""API を Service に組み込んだ全体の動き(pcap の再生・実際の agent(IPC)・停止・起動時の検査・CLI)。"""

from __future__ import annotations

import io
import json
import os
import stat
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest
from api_helpers import TOKEN, WsClient
from conftest import wait_for
from fake_engine import FakeEngine
from test_live import sample_frames
from test_service import agent_cfg, live_frames, read_db, sqlite_cfg, start_service

from netsentinel.cli import netsentinel as entry
from netsentinel.cli import service_cmd
from netsentinel.cli.live_render import render_json
from netsentinel.config import ApiSection, AppConfig
from netsentinel.core.errors import ApiError, ConfigError
from netsentinel.pcap import PcapNgWriter
from netsentinel.service import Service

ENV = {"NETSENTINEL_API_TOKEN": TOKEN}
NOT_ROOT = lambda: 1000  # noqa: E731


@pytest.fixture
def pcap(tmp_path: Path) -> Path:
    path = tmp_path / "t.pcapng"
    with PcapNgWriter(path) as w:
        for f in sample_frames():
            w.write(f)
    return path


def api_cfg(base: AppConfig, **api) -> AppConfig:
    return replace(base, api=ApiSection(enabled=True, port=0, ws_auth_timeout_s=3, **api))


def api_of(svc: Service) -> tuple[str, int]:
    assert wait_for(lambda: svc.api is not None, 5)
    return svc.api.address


def get(svc: Service, path: str, token: str = TOKEN) -> tuple[int, dict]:
    import http.client

    host, port = api_of(svc)
    c = http.client.HTTPConnection(host, port, timeout=5)
    c.request("GET", path, headers={"Authorization": f"Bearer {token}"})
    r = c.getresponse()
    return r.status, json.loads(r.read())


# ---------------------------------------------------------------- 起動前の検査
def test_api_is_off_by_default(pcap, tmp_path) -> None:
    cfg, _ = sqlite_cfg(tmp_path)
    svc = Service(cfg, pcap=pcap, install_signals=False)
    assert svc.run() == 0 and svc.api is None and svc.hub is None


def test_refuses_to_run_the_api_as_root_before_touching_the_database(pcap, tmp_path) -> None:
    cfg, db = sqlite_cfg(tmp_path)
    svc = Service(api_cfg(cfg), env=ENV, pcap=pcap, install_signals=False, euid=lambda: 0)
    with pytest.raises(ConfigError, match="root"):
        svc.run()
    assert not db.exists()  # DB にも、何も作っていない


@pytest.mark.parametrize("env,match", [({}, "トークンがありません"), ({"NETSENTINEL_API_TOKEN": "short"}, "短すぎ")])
def test_missing_or_weak_token_stops_startup(pcap, tmp_path, env, match) -> None:
    cfg, db = sqlite_cfg(tmp_path)
    with pytest.raises(ConfigError, match=match):
        Service(api_cfg(cfg), env=env, pcap=pcap, install_signals=False, euid=NOT_ROOT).run()
    assert not db.exists()


def test_token_file_is_used_when_configured(pcap, tmp_path) -> None:
    f = tmp_path / "tok"
    f.write_text(TOKEN)
    os.chmod(f, 0o600)
    cfg, _ = sqlite_cfg(tmp_path)
    svc = Service(api_cfg(cfg, token_file=str(f)), env={}, pcap=pcap, speed=8, install_signals=False, euid=NOT_ROOT)
    t, result = start_service(svc)
    try:
        assert get(svc, "/api/v1/status")[0] == 200
    finally:
        svc.request_stop()
        t.join(15)
    assert result == [0]


def test_port_in_use_fails_before_capture_starts(pcap, tmp_path) -> None:
    import socket

    blocker = socket.socket()
    blocker.bind(("127.0.0.1", 0))
    blocker.listen()
    port = blocker.getsockname()[1]
    try:
        cfg, db = sqlite_cfg(tmp_path)
        cfg = replace(cfg, api=ApiSection(enabled=True, port=port))
        svc = Service(cfg, env=ENV, pcap=pcap, install_signals=False, euid=NOT_ROOT)
        with pytest.raises(ApiError, match="待ち受けられません"):
            svc.run()
        runs = read_db(db).runs()
        assert len(runs) == 1 and runs[0].end_reason == "error"  # run は正しく閉じられている
        assert svc.pipeline is None  # 取り込みは始めていない
    finally:
        blocker.close()


# ---------------------------------------------------------------- pcap の再生中
def test_api_serves_live_state_during_a_replay_and_closes_afterwards(pcap, tmp_path) -> None:
    cfg, db = sqlite_cfg(tmp_path)
    svc = Service(api_cfg(cfg), env=ENV, pcap=pcap, speed=8, install_signals=False, euid=NOT_ROOT)
    t, result = start_service(svc)
    host, port = api_of(svc)
    try:
        assert wait_for(lambda: svc.hub.seq >= 2, 10)
        st = get(svc, "/api/v1/status")[1]
        assert st["mode"] == "pcap" and st["source"] == "t.pcapng" and st["storage"]["backend"] == "sqlite" and st["version"]
        snap = get(svc, "/api/v1/snapshot")[1]
        assert snap["type"] == "snapshot" and snap["data"]["service"]["mode"] == "pcap" and snap["data"]["source"] == "t.pcapng"
        assert get(svc, "/api/v1/health")[1]["health"]["level"] in ("OK", "WARN", "CRITICAL")
        flows = get(svc, "/api/v1/flows/active?limit=3")[1]["flows"]
        assert 1 <= len(flows) <= 3 and flows[0]["end_reason"] is None
        runs = get(svc, "/api/v1/runs")[1]["runs"]
        assert runs[0]["run_id"] == svc.writer.run_id and runs[0]["iface"] == "t.pcapng" and runs[0]["meta"]["mode"] == "pcap"
        assert get(svc, "/api/v1/storage")[1]["schema_version"] >= 1
        assert get(svc, "/api/v1/status", "wrong-token-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")[0] == 401
    finally:
        t.join(30)
    assert result == [0]
    with pytest.raises(OSError):  # 終わったら、待ち受けも閉じる
        import socket
        socket.create_connection((host, port), timeout=1)


def test_snapshot_has_the_same_shape_as_live_json_plus_service(pcap, tmp_path) -> None:
    cfg, _ = sqlite_cfg(tmp_path)
    svc = Service(api_cfg(cfg), env=ENV, pcap=pcap, speed=8, install_signals=False, euid=NOT_ROOT)
    t, _ = start_service(svc)
    try:
        assert wait_for(lambda: svc.hub.seq >= 2, 10)
        data = get(svc, "/api/v1/snapshot")[1]["data"]
        live_keys = set(json.loads(render_json(svc.monitor.view())))
        assert set(data) == live_keys | {"service"}
        assert set(data["service"]) == {"mode", "agent", "storage", "process"}
        proc = data["service"]["process"]
        assert set(proc) == {"rss_bytes", "peak_rss_bytes", "cpu_seconds", "threads", "open_fds", "cpu_percent"}
        assert proc["rss_bytes"] > 1_000_000 and proc["threads"] >= 2 and proc["open_fds"] >= 3  # API スレッドなどが動いている
        assert get(svc, "/api/v1/status")[1]["process"]["rss_bytes"] > 1_000_000
        assert data["stats"]["totals"]["packets"] >= 0 and "top_sources" in data["stats"]
    finally:
        svc.request_stop()
        t.join(15)


def test_active_flows_endpoint_matches_the_flow_table(pcap, tmp_path) -> None:
    cfg, _ = sqlite_cfg(tmp_path)
    svc = Service(api_cfg(cfg), env=ENV, pcap=pcap, speed=8, install_signals=False, euid=NOT_ROOT)
    t, _ = start_service(svc)
    try:
        assert wait_for(lambda: svc.monitor.traffic.totals().packets > 50, 10)
        api_ids = [f["flow_id"] for f in get(svc, "/api/v1/flows/active?limit=100&sort=packets")[1]["flows"]]
        with svc.monitor.locked():
            direct = [f.flow_id for f in svc.monitor.flow.top(100, "packets")]
        assert api_ids  # 取得の間にもフローは動くので、重なりが(ほぼ)あることだけ確かめる
        assert len(set(api_ids) & set(direct)) >= len(api_ids) - 2
    finally:
        svc.request_stop()
        t.join(15)


# ---------------------------------------------------------------- 実際の agent(IPC)
def test_live_service_with_agent_streams_snapshots_over_websocket(make_env, tmp_path) -> None:
    env = make_env(engines=[FakeEngine(live_frames(600))], connect=False)
    cfg = api_cfg(agent_cfg(env, tmp_path))
    svc = Service(cfg, env=ENV, install_signals=False, euid=NOT_ROOT)
    t, result = start_service(svc)
    host, port = api_of(svc)
    try:
        ws = WsClient(host, port, token_header=TOKEN)
        assert ws.status == 101
        seen = 0
        deadline = time.monotonic() + 10
        total = 0
        while time.monotonic() < deadline:
            snap = ws.recv_json(5, kinds=("snapshot",))
            assert snap["data"]["service"]["mode"] == "live" and snap["data"]["source"] == "fake0"
            total = snap["data"]["stats"]["totals"]["packets"]
            seen += 1
            if total == 600:
                break
        assert total == 600 and seen >= 1  # 画面(live)と同じ数が、WebSocket でも見える
        assert get(svc, "/api/v1/status")[1]["storage"]["run_id"] == svc.writer.run_id
        svc.request_stop()
        assert ws.wait_close(15) == 1001  # 停止では、クライアントに 1001 で知らせる
        ws.close()
    finally:
        svc.request_stop()
        t.join(20)
    assert result == [0]
    repo = read_db(tmp_path / "live.db")
    assert repo.runs()[0].end_reason == "stopped" and repo.counts().flows > 0


def test_agent_reconnect_is_visible_through_the_api(make_env, tmp_path) -> None:
    env = make_env(engines=[FakeEngine(live_frames(100)), FakeEngine(live_frames(100, start=100))], connect=False)
    svc = Service(api_cfg(agent_cfg(env, tmp_path)), env=ENV, install_signals=False, euid=NOT_ROOT)
    t, result = start_service(svc)
    try:
        assert wait_for(lambda: svc.monitor.traffic.totals().packets == 100, 10)
        assert get(svc, "/api/v1/status")[1]["agent"]
    finally:
        svc.request_stop()
        t.join(20)
    assert result == [0]


def test_many_api_clients_do_not_change_how_often_the_monitor_view_is_taken(make_env) -> None:
    """読む人が増えても、解析スレッドの lock を使う view() は tick ごとに 1 回だけ(クライアント数に比例しない)。"""
    env = make_env(engines=[FakeEngine(live_frames(50))], connect=False)
    cfg = api_cfg(agent_cfg(env, None))
    svc = Service(cfg, env=ENV, install_signals=False, euid=NOT_ROOT)
    calls = []
    t, _ = start_service(svc)
    real = svc.monitor.view
    svc.monitor.view = lambda *a, **k: calls.append(time.monotonic()) or real(*a, **k)  # type: ignore[method-assign]
    host, port = api_of(svc)
    clients = [WsClient(host, port, token_header=TOKEN) for _ in range(6)]
    stop = threading.Event()

    def poll() -> None:
        while not stop.is_set():
            get(svc, "/api/v1/snapshot")
            get(svc, "/api/v1/health")

    pollers = [threading.Thread(target=poll) for _ in range(3)]
    [p.start() for p in pollers]
    try:
        time.sleep(2.0)
    finally:
        stop.set()
        [p.join(10) for p in pollers]
        n = len(calls)
        for c in clients:
            c.close()
        svc.request_stop()
        t.join(20)
    assert 12 <= n <= 30  # tick_interval_s = 0.1 → 2 秒で約 20 回。クライアント数・リクエスト数には依らない


def test_api_keeps_working_and_reports_it_when_the_database_is_down(make_env, tmp_path) -> None:
    """保存先が止まっても、API は動き続け、その状態(down)と回復を見せる。"""
    from test_storage_writer import ScriptedRepo

    from netsentinel.core.models import HealthEvent

    repo = ScriptedRepo()
    env = make_env(engines=[FakeEngine(live_frames(100))], connect=False)
    base = replace(agent_cfg(env, None), storage=replace(agent_cfg(env, tmp_path).storage, backend="memory"))
    svc = Service(api_cfg(base), env=ENV, repo=repo, install_signals=False, euid=NOT_ROOT)
    t, _ = start_service(svc)
    try:
        assert wait_for(lambda: svc.monitor.traffic.totals().packets == 100 and svc.hub.seq >= 1, 10)  # 最初の tick を待つ(それまでは 503)
        assert get(svc, "/api/v1/status")[1]["storage"]["down"] is False
        repo.retryable_failures = 10**6
        svc.writer.add_event(HealthEvent(time.time_ns(), 1, "x", "書き込みを試させる"))
        assert wait_for(lambda: get(svc, "/api/v1/status")[1]["storage"]["down"] is True, 10)
        assert wait_for(lambda: get(svc, "/api/v1/snapshot")[1]["data"]["service"]["storage"]["down"] is True, 10)
        assert get(svc, "/api/v1/snapshot")[0] == 200 and get(svc, "/api/v1/health")[0] == 200  # live は止まらない
        repo.retryable_failures = 0
        assert wait_for(lambda: get(svc, "/api/v1/status")[1]["storage"]["down"] is False, 15)  # バックオフ(最大 1 秒)のあと回復
        assert wait_for(lambda: any(e["code"] == "x" for e in get(svc, "/api/v1/events")[1]["events"]), 10)  # 溜めた分が書かれ、履歴で読める
    finally:
        svc.request_stop()
        t.join(20)


# ---------------------------------------------------------------- CLI
def test_cli_api_token_prints_a_valid_token() -> None:
    out = io.StringIO()
    assert service_cmd.api_main(["token"], out=out) == 0
    token = out.getvalue().strip()
    from netsentinel.config.loader import token_problem
    assert token_problem(token) is None and len(token) >= 43


def test_cli_api_token_write_creates_a_0600_file_and_does_not_print_it(tmp_path) -> None:
    p = tmp_path / "api.token"
    out = io.StringIO()
    assert service_cmd.api_main(["token", "--write", str(p)], out=out) == 0
    token = p.read_text().strip()
    assert stat.S_IMODE(p.stat().st_mode) == 0o600 and token not in out.getvalue() and str(p) in out.getvalue()
    from netsentinel.config import read_api_token
    assert read_api_token("X", str(p), {}) == token  # そのまま設定で使える
    assert service_cmd.api_main(["token", "--write", str(p)], out=io.StringIO()) == 1  # 既存のファイルは上書きしない
    assert p.read_text().strip() == token


def test_entry_point_dispatches_api() -> None:
    assert entry.main(["api", "token"]) == 0
    with pytest.raises(SystemExit) as ei:
        entry.main(["api"])  # サブコマンドが無い: argparse が使い方の誤り(2)で終わる
    assert ei.value.code == 2


def test_config_check_warns_about_api_problems(tmp_path) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text('[api]\nenabled = true\n[storage]\nbackend = "none"\n')
    os.chmod(cfg, 0o600)
    out = io.StringIO()
    assert service_cmd.config_main(["check", "-c", str(cfg)], env={}, out=out) == 0
    text = out.getvalue()
    assert "トークンがありません" in text and "404" in text
    out = io.StringIO()
    service_cmd.config_main(["check", "-c", str(cfg)], env=ENV, out=out)
    assert "トークンがありません" not in out.getvalue()


def test_config_check_rejects_a_public_bind(tmp_path) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text('[api]\nenabled = true\nhost = "0.0.0.0"\n')
    os.chmod(cfg, 0o600)
    assert service_cmd.config_main(["check", "-c", str(cfg)], env=ENV, out=io.StringIO()) == 78


def test_run_main_exit_codes_for_api_errors(tmp_path, pcap, monkeypatch, capsys) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text('[api]\nenabled = true\nport = 0\n[logging]\nlevel = "ERROR"\n')
    os.chmod(cfg, 0o600)
    monkeypatch.setattr(os, "geteuid", NOT_ROOT)
    assert service_cmd.run_main(["-c", str(cfg), "--pcap", str(pcap)], env={}) == 78  # トークンなし → 設定の誤り(再起動しない)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert service_cmd.run_main(["-c", str(cfg), "--pcap", str(pcap)], env=ENV) == 78  # root
    assert "root" in capsys.readouterr().err


def test_a_snapshot_is_available_the_moment_the_service_is_ready(make_env) -> None:
    env = make_env(engines=[FakeEngine()], connect=False)
    cfg = replace(api_cfg(agent_cfg(env, None)), service=replace(agent_cfg(env, None).service, tick_interval_s=30.0))  # tick は来ない
    svc = Service(cfg, env=ENV, install_signals=False, euid=NOT_ROOT)
    t, _ = start_service(svc)
    try:
        status, doc = get(svc, "/api/v1/snapshot")
        assert status == 200 and doc["seq"] == 1 and doc["data"]["service"]["mode"] == "live"
    finally:
        svc.request_stop()
        t.join(20)
