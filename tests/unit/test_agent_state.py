"""agent につながる前に「取り込みを開始しました」「監視中」と出さないこと(R1 P6 の回帰テスト)。

不具合: agent が居なくても core のログに「取り込みを開始しました」、systemd の状態に「監視中」が出て、
画面の agent 欄は空欄だった。動いているように見えるのに、何も取り込んでいない。
"""

from __future__ import annotations

import logging
import os
import socket
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import wait_for
from fake_engine import FakeEngine
from test_service import live_frames, start_service

from netsentinel.config.schema import AgentSection, AppConfig, LoggingSection, ServiceSection
from netsentinel.service.runner import Service

STARTED = "取り込みを開始しました"
WAITING = "agent の接続待ち"


@pytest.fixture
def systemd_socket(run_dir: Path) -> Iterator[tuple[dict[str, str], callable]]:
    """NOTIFY_SOCKET の代わり。(Service に渡す env, これまでに届いた通知を返す関数)"""
    path = run_dir / "notify"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.bind(str(path))
    sock.setblocking(False)
    got: list[str] = []

    def received() -> list[str]:
        while True:
            try:
                got.append(sock.recv(4096).decode())
            except BlockingIOError:
                return list(got)

    yield {"NOTIFY_SOCKET": str(path)}, received
    sock.close()


@pytest.fixture
def messages(caplog) -> Iterator[callable]:
    logger = logging.getLogger("netsentinel.service")
    old = logger.propagate
    logger.propagate = True
    with caplog.at_level(logging.INFO, logger="netsentinel.service"):
        yield lambda: [r.getMessage() for r in caplog.records if r.name == "netsentinel.service"]
    logger.propagate = old


def config(run_dir: Path) -> AppConfig:
    agent = AgentSection(run_dir=run_dir, uids=(os.geteuid(),), iface="fake0", reconnect_initial_s=0.05, reconnect_max_s=0.2)
    # stats_interval_s を長くする: 状態の通知が、周期のログを待たずに届くことを確かめる
    return AppConfig(agent=agent, logging=LoggingSection(level="INFO", stats_interval_s=3600), service=ServiceSection(tick_interval_s=0.05))


def engine() -> FakeEngine:
    return FakeEngine(live_frames(5))


def statuses(received) -> list[str]:
    return [line[len("STATUS="):] for msg in received() for line in msg.split("\n") if line.startswith("STATUS=")]


def test_without_an_agent_nothing_claims_that_capture_started(make_env, run_dir, systemd_socket, messages) -> None:
    env, received = systemd_socket
    svc = Service(config(run_dir), env=env, install_signals=False)
    thread, result = start_service(svc)
    try:
        # core は agent より先に起動してよい: READY は送る(送らないと Type=notify のユニットが起動失敗になる)
        assert wait_for(lambda: any(m.startswith("READY=1") for m in received()))
        assert statuses(received) == [f"{WAITING}: fake0"]
        assert any(m.startswith(WAITING) for m in messages()) and not any(STARTED in m for m in messages())
        assert svc._service_info(None)["agent"] == WAITING  # 画面の「agent:」欄

        make_env(engines=[engine()], connect=False)  # あとから agent が起動
        assert wait_for(lambda: statuses(received)[-1] == "監視中: fake0", timeout=10)
        assert [m for m in messages() if STARTED in m] == [f"{STARTED}: source=fake0 storage=none"]
        assert svc._service_info(None)["agent"] == "agent に接続中"
    finally:
        svc.request_stop()
        thread.join(15)
    assert result == [0]


def test_with_an_agent_already_running_start_is_announced_once(make_env, run_dir, systemd_socket, messages) -> None:
    env, received = systemd_socket
    make_env(engines=[engine()], connect=False)
    svc = Service(config(run_dir), env=env, install_signals=False)
    thread, result = start_service(svc)
    try:
        assert wait_for(lambda: statuses(received))
        assert statuses(received)[0] == "監視中: fake0"
        assert len([m for m in messages() if STARTED in m]) == 1
        assert not any(WAITING in m for m in messages())
    finally:
        svc.request_stop()
        thread.join(15)
    assert result == [0]


def test_losing_the_agent_updates_the_systemd_status_at_once(make_env, run_dir, systemd_socket, messages) -> None:
    env, received = systemd_socket
    agent = make_env(engines=[engine()], connect=False)
    svc = Service(config(run_dir), env=env, install_signals=False)
    thread, result = start_service(svc)
    try:
        assert wait_for(lambda: svc.monitor.traffic.totals().packets == 5, timeout=10)
        agent.server.close()
        assert wait_for(lambda: statuses(received)[-1] == "agent との接続が切れています(再接続中): fake0", timeout=10)
        assert len([m for m in messages() if STARTED in m]) == 1
    finally:
        svc.request_stop()
        thread.join(15)
    assert result == [0]
