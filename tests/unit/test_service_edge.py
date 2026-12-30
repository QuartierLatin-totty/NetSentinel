"""サービスの細部(ミューテーションテストで見つかった確認): 健全性の基準・削除スレッド・loopback の二重計上の除外。"""

from __future__ import annotations

import socket
import time
from dataclasses import replace

import analysis_builders as ab
from conftest import wait_for
from fake_engine import FakeEngine
from test_service import QUIET, agent_cfg, sqlite_cfg, start_service
from test_live import frame

from netsentinel.config import AgentSection, AppConfig, ServiceSection
from netsentinel.core.models import Direction, InterfaceInfo, LinkType, OperState
from netsentinel.service import Service
from netsentinel.storage.retention import cutoffs


def lo_frames(n: int):
    """lo は、同じパケットが OUT と IN の 2 回見える。"""
    idx = socket.if_nametoindex("lo")
    now = time.time()
    out = []
    for i in range(n):
        data = ab.tcp4_frame(b"x" * 50, flags=0x10, sport=50000 + i % 2, dport=443)
        out.append(frame(now + i * 1e-4, data, Direction.OUT, ifindex=idx))
        out.append(frame(now + i * 1e-4 + 1e-6, data, Direction.IN, ifindex=idx))
    return out


def lo_lister():
    def info(name: str, index: int) -> InterfaceInfo:
        return InterfaceInfo(name=name, index=index, admin_up=True, operstate=OperState.UP, mtu=1500, mac="02:00:00:00:00:01",
                             is_loopback=name == "lo", is_virtual=False, link_type=LinkType.ETHERNET)
    return [info("fake0", 1), info("lo", socket.if_nametoindex("lo"))]


def test_health_baseline_is_taken_before_capture_starts(make_env) -> None:
    """最初の tick(ここでは 30 秒後)を待たずに、基準の 1 点がある。取り込み開始直後の出来事も、増分として見えるように。"""
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    cfg = replace(agent_cfg(env, None), service=ServiceSection(tick_interval_s=30.0))
    svc = Service(cfg, install_signals=False)
    t, result = start_service(svc)
    try:
        assert len(svc.monitor.health._history) == 1  # noqa: SLF001
    finally:
        svc.request_stop()
        t.join(10)
    assert result == [0]


def test_purger_and_recorder_exist_for_a_live_service_with_storage(make_env, tmp_path) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    svc = Service(agent_cfg(env, tmp_path), install_signals=False)
    t, result = start_service(svc)
    assert svc.purger is not None and svc.recorder is not None
    svc.request_stop()
    t.join(15)
    assert result == [0]


def test_no_purger_or_recorder_without_storage(make_env) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    svc = Service(agent_cfg(env, None), duration=0.3, install_signals=False)  # 保存なし: 削除するものがない
    svc.run()
    assert svc.purger is None and svc.recorder is None


def test_stop_request_is_honoured_quickly_even_with_a_long_tick(make_env) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    cfg = replace(agent_cfg(env, None), service=ServiceSection(tick_interval_s=30.0))
    svc = Service(cfg, install_signals=False)
    t, result = start_service(svc)
    t0 = time.monotonic()
    svc.request_stop()
    t.join(10)
    assert result == [0] and time.monotonic() - t0 < 3


def test_pcap_import_never_deletes_by_age(tmp_path) -> None:
    from netsentinel.pcap import PcapNgWriter
    from test_live import sample_frames

    p = tmp_path / "x.pcapng"
    with PcapNgWriter(p) as w:
        for f in sample_frames()[:50]:
            w.write(f)
    cfg, _ = sqlite_cfg(tmp_path)
    svc = Service(cfg, pcap=p, install_signals=False)
    svc.run()
    # 過去の pcap の時刻で、保存期間の削除をしてはいけない(取り込んだものを消してしまう)。容量の上限だけは守る
    assert set(cutoffs(svc.purger.policy, 10**19).values()) == {None}


def test_loopback_in_copies_are_not_double_counted_when_listed_in_config(make_env) -> None:
    env = make_env(engines=[FakeEngine(lo_frames(100))], connect=False)
    cfg = replace(agent_cfg(env, None), agent=replace(agent_cfg(env, None).agent, loopback_interfaces=("lo",)))
    svc = Service(cfg, install_signals=False)
    t, result = start_service(svc)
    assert wait_for(lambda: svc.monitor.traffic.totals().packets + svc.monitor.traffic.snapshot().ignored_loopback_dup == 200, timeout=10)
    svc.request_stop()
    t.join(15)
    snap = svc.monitor.traffic.snapshot()
    assert snap.totals.packets == 100 and snap.ignored_loopback_dup == 100  # OUT だけ数え、IN の複製は除外


def test_loopback_is_automatic_when_the_monitored_interface_is_lo(make_env) -> None:
    env = make_env(engines=[FakeEngine(lo_frames(60))], connect=False, allowed_interfaces=frozenset({"lo"}), interface_lister=lo_lister)
    cfg = AppConfig(agent=AgentSection(run_dir=env.run_dir, uids=(env.config.allowed_uids and next(iter(env.config.allowed_uids)),), iface="lo",
                                       reconnect_initial_s=0.05, reconnect_max_s=0.2), logging=QUIET, service=ServiceSection(tick_interval_s=0.1))
    svc = Service(cfg, install_signals=False)
    t, result = start_service(svc)
    assert wait_for(lambda: svc.monitor.traffic.snapshot().ignored_loopback_dup == 60, timeout=10)
    svc.request_stop()
    t.join(15)
    assert svc.monitor.traffic.snapshot().totals.packets == 60 and result == [0]


def test_unknown_loopback_interface_is_a_config_error() -> None:
    import pytest

    from netsentinel.core.errors import ConfigError

    cfg = AppConfig(agent=AgentSection(iface="eth0", loopback_interfaces=("no-such-if0",)), logging=QUIET)
    with pytest.raises(ConfigError, match="no-such-if0"):
        Service(cfg, install_signals=False).run()


def test_pipeline_overflow_policy_block_for_pcap_drop_for_live(make_env, tmp_path) -> None:
    from netsentinel.pcap import PcapNgWriter
    from test_live import sample_frames

    p = tmp_path / "o.pcapng"
    with PcapNgWriter(p) as w:
        for f in sample_frames()[:20]:
            w.write(f)
    replay = Service(AppConfig(logging=QUIET), pcap=p, install_signals=False)
    replay.run()
    assert replay.pipeline._overflow == "block"  # noqa: SLF001  取り込みでは 1 つも落とさない(待つ)
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    live = Service(agent_cfg(env, None), duration=0.3, install_signals=False)
    live.run()
    assert live.pipeline._overflow == "drop"  # noqa: SLF001  ライブでは通信を止めない(溢れたら捨てて数える)


def test_periodic_work_runs_once_per_tick_not_every_poll(make_env, monkeypatch) -> None:
    from netsentinel.service.monitor import Monitor

    calls = []
    orig = Monitor.view

    def counting(self, **kw):
        calls.append(time.monotonic())
        return orig(self, **kw)

    monkeypatch.setattr(Monitor, "view", counting)
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    cfg = replace(agent_cfg(env, None), service=ServiceSection(tick_interval_s=0.5, shutdown_timeout_s=10))
    Service(cfg, duration=1.3, install_signals=False).run()
    assert 3 <= len(calls) <= 6  # 基準 1 + tick 2 回 + 最後の 1 回(0.1 秒ごとの待ちで、毎回は走らない)
