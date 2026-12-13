"""対応の通し試験: (1) サービス(pcap)の dry_run、(2) 実ソケットの responder とマネージャ、(3) 敵対的・偽装の状況。"""

from __future__ import annotations

import os
import threading
import time

import pytest
from detect_traffic import full_day
from response_helpers import Clock, alert

from netsentinel.cli import response as cli
from netsentinel.config import AppConfig, LoggingSection, StorageSection
from netsentinel.core.errors import IpcError, ResponderError
from netsentinel.core.models import Severity
from netsentinel.detect import BadIpConfig, DetectConfig
from netsentinel.pcap import PcapNgWriter
from netsentinel.response import actions
from netsentinel.response.client import ResponderClient
from netsentinel.response.config import ResponseConfig, RuleConfig
from netsentinel.response.manager import ResponseManager
from netsentinel.response.safety import HostFacts
from netsentinel.responder.backend import FakeBackend
from netsentinel.responder.server import Handler, ResponderConfig, ResponderServer
from netsentinel.service import Service
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector

# detect_traffic の登場人物: 被害者 10.0.0.2 / ビーコンの端末 10.0.0.17 / 悪性 IP と通信する端末 10.0.0.18 / ゲートウェイ兼リゾルバ 10.0.0.1
LAN_FACTS = HostFacts(local=("10.0.0.2", "10.0.0.17", "10.0.0.18"), gateways=("10.0.0.1",), dns=("10.0.0.1",))


@pytest.fixture(scope="module")
def attack_pcap(tmp_path_factory):
    d = tmp_path_factory.mktemp("resp")
    path, bl = d / "attack.pcapng", d / "bad.txt"
    with PcapNgWriter(path) as w:
        for f in full_day(attacks=True):
            w.write(f)
    bl.write_text("203.0.113.250\n")
    bl.chmod(0o644)
    return path, bl


def service(cfg_resp: ResponseConfig, pcap, bl, **kw):
    cfg = AppConfig(logging=LoggingSection(level="ERROR"), detect=DetectConfig(bad_ip=BadIpConfig(files=(str(bl),))), response=cfg_resp, **kw)
    return Service(cfg, pcap=pcap, install_signals=False, response_facts=lambda: LAN_FACTS)


def test_service_replay_proposes_dry_run_actions_for_exactly_the_right_alerts(attack_pcap) -> None:
    pcap, bl = attack_pcap
    svc = service(ResponseConfig(mode="dry_run", beacon=RuleConfig(True, 1, 0), bad_ip=RuleConfig(True, 1, 0)), pcap, bl)
    assert svc.run() == 0
    rows = svc.response.repo.query_actions(limit=100)
    got = {(a.detector, a.direction, a.addr, a.status) for a in rows}
    assert ("port_scan", "in", "203.0.113.9", "dry_run") in got and ("bad_ip", "out", "203.0.113.250", "dry_run") in got
    assert any(d == "beacon" and dr == "out" for d, dr, _a, _s in got)
    assert {a.status for a in rows} == {"dry_run"} and {a.detector for a in rows} <= {"port_scan", "beacon", "bad_ip"}  # syn_flood / dns は提案が無い
    assert not {a.addr for a in rows} & {"10.0.0.1", "10.0.0.2", "10.0.0.17", "10.0.0.18"}  # 保護対象・自分自身は、決して入らない


def test_replay_never_touches_the_responder_even_if_approve_is_configured(attack_pcap, tmp_path) -> None:
    pcap, bl = attack_pcap
    cfg = AppConfig(logging=LoggingSection(level="ERROR"), storage=StorageSection(backend="sqlite", path=str(tmp_path / "n.db"), flush_interval_s=0.05),
                    detect=DetectConfig(bad_ip=BadIpConfig(files=(str(bl),))),
                    response=ResponseConfig(mode="auto", socket=str(tmp_path / "nonexistent.sock"), bad_ip=RuleConfig(True, 1, 0)))
    svc = Service(cfg, pcap=pcap, install_signals=False, response_facts=lambda: LAN_FACTS)
    assert svc.run() == 0
    assert svc.response.mode == "dry_run" and svc.response.client is None
    repo = SqlRepository(SqliteConnector(tmp_path / "n.db"))
    repo.migrate()
    assert repo.counts().actions == 0  # 再生の記録は、本番の DB には入れない(メモリだけ)
    assert len(svc.response.repo.query_actions()) >= 2


def test_response_off_creates_no_manager_and_dry_run_works_without_storage(attack_pcap) -> None:
    pcap, bl = attack_pcap
    svc = service(ResponseConfig(mode="off"), pcap, bl)
    assert svc.run() == 0 and svc.response is None
    svc2 = service(ResponseConfig(mode="dry_run"), pcap, bl)
    assert svc2.run() == 0 and svc2.response.repo.counts().actions >= 1


# ---------------------------------------------------------------- 実ソケット

@pytest.fixture
def live(tmp_path):
    clk = Clock()
    backend = FakeBackend(clk.mono)
    rc = ResponderConfig(tmp_path / "run" / "r.sock", frozenset({os.geteuid()}), (), 3600, 64, 600)
    srv = ResponderServer(rc, Handler(rc, backend, clock=clk.mono, facts=lambda: LAN_FACTS))
    srv.start()
    client = ResponderClient(rc.socket_path, timeout_s=2.0)
    yield clk, backend, srv, rc, client
    client.close()
    srv.close()


def test_client_over_a_real_socket(live) -> None:
    _clk, backend, _srv, _rc, c = live
    c.ping()
    assert c.block("in", "203.0.113.9", 60, "理由", 3)["replaced"] is False
    assert c.entries()[0]["addr"] == "203.0.113.9" and c.status()["entries"] == 1
    with pytest.raises(ResponderError) as e:
        c.block("in", "10.0.0.1", 60)
    assert e.value.code == "refused"
    assert c.unblock("in", "203.0.113.9") is True and c.unblock("in", "203.0.113.9") is False
    c.block("out", "198.51.100.1", 60)
    assert c.flush() == 1 and backend.list() == []


def test_client_reconnects_after_the_responder_restarts_and_reports_when_it_is_down(live, tmp_path) -> None:
    clk, backend, srv, rc, c = live
    c.ping()
    srv.close()
    with pytest.raises(IpcError):
        c.ping()  # 古い接続は切れ、張り直しも失敗 → IpcError(ResponderError ではない)
    srv2 = ResponderServer(rc, Handler(rc, backend, clock=clk.mono, facts=lambda: LAN_FACTS))
    srv2.start()
    try:
        c.ping()  # 起動し直したら、自動で復帰する
    finally:
        srv2.close()


def test_manager_end_to_end_over_the_socket_with_a_repository_on_disk(live, tmp_path) -> None:
    clk, backend, _srv, rc, client = live
    repo = SqlRepository(SqliteConnector(tmp_path / "n.db"))
    repo.migrate()
    cfg = ResponseConfig(mode="auto", ttl_s=300)
    mgr = ResponseManager(cfg, repo, client, facts=lambda: LAN_FACTS, clock_ns=clk, start=False)
    mgr.on_alert(alert(src="203.0.113.9", dst="10.0.0.2", ts=clk.ns))
    mgr.tick(clk.ns)
    assert [e.addr for e in backend.list()] == ["203.0.113.9"] and repo.query_actions()[0].status == "applied"
    clk.advance(301)
    mgr.tick(clk.ns)
    assert backend.list() == [] and repo.query_actions()[0].status == "expired"
    repo.close()


def test_background_thread_runs_ticks_and_stops_cleanly(live) -> None:
    clk, backend, _srv, _rc, client = live
    repo = MemoryRepository()
    repo.migrate()
    mgr = ResponseManager(ResponseConfig(mode="auto"), repo, client, facts=lambda: LAN_FACTS, clock_ns=time.time_ns, tick_interval_s=0.02)
    mgr.on_alert(alert(src="203.0.113.9", dst="10.0.0.2", ts=time.time_ns()))
    deadline = time.monotonic() + 5
    while not backend.list() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert [e.addr for e in backend.list()] == ["203.0.113.9"]
    t0 = time.monotonic()
    mgr.close()
    assert time.monotonic() - t0 < 3 and not mgr._thread.is_alive()  # noqa: SLF001


# ---------------------------------------------------------------- 敵対的・偽装

def test_spoofed_source_attack_cannot_make_us_cut_off_our_gateway_dns_or_ourselves(live) -> None:
    """攻撃者が、ゲートウェイ・DNS・自分自身の送信元アドレスを偽ってスキャンを送っても、遮断の提案にも適用にもならない(自動モードでも)。"""
    clk, backend, _srv, _rc, client = live
    repo = MemoryRepository()
    repo.migrate()
    mgr = ResponseManager(ResponseConfig(mode="auto"), repo, client, facts=lambda: LAN_FACTS, clock_ns=clk, start=False)
    for victim_src in ("10.0.0.1", "10.0.0.2", "10.0.0.17", "127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "::1", "::ffff:10.0.0.1"):
        mgr.on_alert(alert(src=victim_src, dst="10.0.0.2", ts=clk.ns))
        mgr.on_alert(alert("beacon", "tcp", Severity.HIGH, "10.0.0.2", victim_src, ts=clk.ns))
        mgr.on_alert(alert("bad_ip", "outbound", Severity.HIGH, "10.0.0.2", victim_src, details={"listed": victim_src}, ts=clk.ns))
    mgr.tick(clk.ns)
    assert backend.list() == [] and not [a for a in repo.query_actions() if a.status in ("applied", "approved")]


def test_syn_flood_and_dns_alerts_never_cause_any_block_in_auto_mode(live) -> None:
    clk, backend, _srv, _rc, client = live
    repo = MemoryRepository()
    repo.migrate()
    mgr = ResponseManager(ResponseConfig(mode="auto"), repo, client, facts=lambda: LAN_FACTS, clock_ns=clk, start=False)
    for i in range(200):
        mgr.on_alert(alert("syn_flood", "distributed", Severity.HIGH, f"203.0.113.{i % 250 + 1}", "10.0.0.2", ts=clk.ns))
        mgr.on_alert(alert("dns", "nxdomain_burst", Severity.HIGH, "10.0.0.2", "10.0.0.1", ts=clk.ns))
    mgr.tick(clk.ns)
    assert backend.list() == [] and repo.query_actions() == [] and mgr.counters["skip:no_rule"] == 400


def test_a_compromised_core_cannot_exceed_the_responder_limits(live) -> None:
    """core が乗っ取られて、任意の要求を送れても(manager を通さず、client を直接使っても)、responder の上限を超えられない。"""
    clk, backend, _srv, _rc, c = live
    refused = limit = 0
    for i in range(100):
        try:
            c.block("in", f"198.51.{i // 250}.{i % 250 + 1}", 60)
        except ResponderError as e:
            refused += e.code == "refused"
            limit += e.code == "limit"
    assert len(backend.list()) <= 64 and limit > 0  # 1 分あたり 600 件の上限の内でも、同時 64 件で止まる
    for bad in ("10.0.0.0/8", "0.0.0.0", "10.0.0.2", "10.0.0.1"):
        with pytest.raises(ResponderError):
            c.block("out", bad, 60)
    with pytest.raises(ResponderError, match="上限"):
        c.block("in", "203.0.113.1", 7200)


def test_no_database_row_can_make_the_service_block_a_protected_address(live) -> None:
    """DB を直接書き換えられて、保護アドレスの approved 行を入れられても、responder が拒否し、記録は failed になる(遮断されない)。"""
    from netsentinel.core.models import ActionRecord

    clk, backend, _srv, _rc, client = live
    repo = MemoryRepository()
    repo.migrate()
    repo.insert_action(ActionRecord(0, clk.ns, clk.ns, "approved", "in", "10.0.0.1", 600, source="manual", actor="attacker"))
    mgr = ResponseManager(ResponseConfig(mode="approve"), repo, client, facts=lambda: HostFacts(), clock_ns=clk, start=False)  # core は何も知らない
    mgr.tick(clk.ns)
    assert backend.list() == [] and repo.query_actions()[0].status == "failed"


def test_cli_and_service_cooperate_through_the_database_with_real_sockets(live, tmp_path) -> None:
    import io

    clk, backend, _srv, _rc, client = live
    db = tmp_path / "n.db"
    toml = tmp_path / "n.toml"
    toml.write_text(f'[storage]\nbackend = "sqlite"\npath = "{db}"\n[response]\nmode = "approve"\n')
    toml.chmod(0o600)
    repo = SqlRepository(SqliteConnector(db))
    repo.migrate()
    mgr = ResponseManager(ResponseConfig(mode="approve"), repo, client, facts=lambda: LAN_FACTS, clock_ns=clk, start=False)
    mgr.on_alert(alert(src="203.0.113.9", dst="10.0.0.2", ts=clk.ns))
    mgr.tick(clk.ns)
    out = io.StringIO()
    assert cli.main(["approve", "1", "-c", str(toml)], env={}, out=out, clock_ns=clk, facts=lambda: LAN_FACTS, actor=lambda: "cli:t") == 0
    clk.advance(2)
    mgr.tick(clk.ns)
    assert [e.addr for e in backend.list()] == ["203.0.113.9"]
    assert actions is not None and threading.active_count() >= 1
    repo.close()
