"""netsentinel live: LiveMonitor(排他・時計・健全性への接続)と、CLI を pcap 再生と実際の agent(IPC)の両方で通す。"""

from __future__ import annotations

import io
import json
import os
import signal
import socket
import threading
import time
from pathlib import Path

import analysis_builders as ab
import dns_builders as dnsb
import pytest
from conftest import wait_for
from fake_engine import FakeEngine
from flow_builders import handshake, pkt

from netsentinel.analysis import AnalysisSink
from netsentinel.cli import live
from netsentinel.cli import netsentinel as entry
from netsentinel.cli.live import LiveMonitor, LockedConsumer
from netsentinel.core.models import Direction, FrameBatch, HealthLevel, LinkType, RawFrame
from netsentinel.ipc.client import AgentClient
from netsentinel.pcap import PcapNgWriter
from netsentinel.pipeline import PipelineStats

NS = 1_000_000_000
T0 = 1_700_000_000


def frame(t: float, data: bytes, d: Direction = Direction.OUT, iface: str = "eth0", ifindex: int = 2) -> RawFrame:
    return RawFrame(ts_ns=round(t * NS), data=data, wire_len=len(data), cap_len=len(data), ifindex=ifindex,
                    link_type=LinkType.ETHERNET, direction=d, iface=iface)


def sample_frames() -> list[RawFrame]:
    """20 秒ぶん: 毎秒 TCP が 10 + n 個、DNS の問い合わせ 1 + NXDOMAIN 応答 1(合計 20×(10..29)+40)。"""
    out = []
    for sec in range(20):
        for i in range(10 + sec):
            out.append(frame(T0 + sec + i / 100, ab.tcp4_frame(b"x" * 200, flags=0x10, sport=50000 + i % 4, dport=443)))
        out.append(frame(T0 + sec + 0.5, ab.udp4_frame(dnsb.simple_query(f"Host{sec % 3}.Example.com"), 53000, 53)))
        resp = dnsb.header(1, qr=1, rcode=3, qd=1) + dnsb.question(dnsb.name(f"nx{sec}.evil.test"))
        out.append(frame(T0 + sec + 0.6, ab.udp4_frame(resp, 53, 53000), Direction.IN))
    return out


EXPECTED = 20 * 10 + sum(range(20)) + 40  # TCP 200 + 190、DNS 40


@pytest.fixture
def pcap(tmp_path: Path) -> Path:
    path = tmp_path / "t.pcapng"
    with PcapNgWriter(path) as w:
        for f in sample_frames():
            w.write(f)
    return path


def run_cli(argv: list[str], capsys) -> tuple[int, str, str]:
    code = live.main(argv)
    cap = capsys.readouterr()
    return code, cap.out, cap.err


# ---------------------------------------------------------------- LockedConsumer
def test_locked_consumer_serializes_and_forwards_close() -> None:
    lock = threading.Lock()
    calls: list[str] = []

    class Inner:
        consumer_name = "Inner1"

        def on_packets(self, frames, summaries):
            calls.append("on")
            assert lock.locked()  # 呼ばれている間は lock を持っている

        def close(self):
            calls.append("close")
            assert lock.locked()

    lc = LockedConsumer(Inner(), lock)
    lc.on_packets((), ())
    lc.close()
    assert calls == ["on", "close"] and lc.consumer_name == "Inner1" and not lock.locked()
    calls.clear()
    LockedConsumer(Inner(), lock, forward_close=False).close()
    assert calls == []


def test_locked_consumer_names_show_up_in_analysis_stats() -> None:
    m = LiveMonitor("x", wall_clock=False)
    sink = m.make_sink()
    assert [c.consumer_name for c in m.consumers] == ["FlowTable", "TrafficStats", "DnsStats"]
    assert sink.stats().consumer_errors == {}


# ---------------------------------------------------------------- LiveMonitor
def test_wall_clock_tick_expires_flows_without_any_new_packet() -> None:
    now = [T0 * NS]
    m = LiveMonitor("eth0", wall_clock=True, clock=lambda: now[0])
    m.flow.on_packets((), [*handshake(float(T0))])
    m.traffic.on_packets((), [])
    assert m.view().flow_stats.flows_active == 1
    now[0] = (T0 + 400) * NS  # パケットが来ないまま 400 秒(TCP の無通信 300 秒を超える)
    v = m.view()
    assert v.flow_stats.flows_active == 0 and v.flow_stats.exported == 1 and v.flow_stats.exported_by_reason == {"IDLE_TIMEOUT": 1}


def test_top_flows_refresh_is_throttled_only_for_big_tables() -> None:
    now = [T0 * NS]
    m = LiveMonitor("x", wall_clock=False, clock=lambda: now[0])
    m.TOP_FLOWS_BIG_TABLE = 10
    m.flow.on_packets((), [pkt(1.0, "10.0.0.1", 1000 + i, "10.0.0.2", 80, flags=0x10, payload=10) for i in range(5)])
    a = m.view().top_flows
    m.flow.on_packets((), [pkt(2.0, "10.0.0.1", 1000, "10.0.0.2", 80, flags=0x10, payload=900)])
    assert m.view().top_flows != a  # 小さい表: 毎回最新
    m.flow.on_packets((), [pkt(3.0, "10.0.0.1", 2000 + i, "10.0.0.2", 80, flags=0x10) for i in range(20)])  # 大きい表になる
    b = m.view().top_flows  # ここで更新される(キャッシュ時刻を記録)
    m.flow.on_packets((), [pkt(4.0, "10.0.0.1", 2000, "10.0.0.2", 80, flags=0x10, payload=1400)])
    now[0] += 4 * NS
    assert m.view().top_flows is b  # 5 秒未満: 前の結果のまま
    now[0] += 1 * NS
    assert m.view().top_flows != b  # 5 秒たつと更新
    m.flow.on_packets((), [pkt(5.0, "10.0.0.1", 2001, "10.0.0.2", 80, flags=0x10, payload=1400)])
    final = m.view(finished=True).top_flows
    assert {r.client_port for r in final} >= {2001}  # 最後の表示は必ず最新


def test_replay_mode_never_uses_the_wall_clock() -> None:
    m = LiveMonitor("x", wall_clock=False, clock=lambda: 10**18)  # 壁時計はずっと先。使っていたら結果が変わる
    m.flow.on_packets((), handshake(1.0))
    v = m.view()
    assert v.flow_stats.flows_active == 1 and v.stats.now_ns < 10**10


def test_view_maps_pipeline_and_analysis_counters_into_health() -> None:
    now = [0]

    class FakePipe:
        def __init__(self):
            self.ps = PipelineStats(frames_in=0)

        def stats(self):
            return self.ps

    m = LiveMonitor("eth0", wall_clock=True, clock=lambda: now[0])
    pipe = FakePipe()
    m.pipeline = pipe  # type: ignore[assignment]
    m.make_sink()
    assert m.view().health.level == HealthLevel.OK  # 基準
    from netsentinel.core.models import FrameSourceStats
    now[0] = NS
    pipe.ps = PipelineStats(frames_in=1000, frames_dropped=3, source=FrameSourceStats(kernel_drops=5, agent_drops=2, lost_batches=1),
                            sink_errors={"S": 2}, disabled_sinks=("PcapSink",))
    v = m.view()
    codes = {i.code for i in v.health.issues}
    assert v.health.recent_drops == 10 and v.health.total_drops == 10
    assert codes >= {"drops", "lost_batches", "component_errors", "disabled"}
    assert v.health.level == HealthLevel.CRITICAL
    pipe.ps = PipelineStats(frames_in=2000, end_reason="source_error")
    now[0] = 2 * NS
    assert "capture_down" in {i.code for i in m.view().health.issues}  # agent との通信が切れた


def test_view_reports_flow_table_pressure() -> None:
    from netsentinel.flow import FlowConfig

    m = LiveMonitor("x", wall_clock=False, flow_config=FlowConfig(max_flows=10, max_unanswered=10))
    m.flow.on_packets((), [pkt(1.0, "10.0.0.1", 1000 + i, "10.0.0.2", 80, flags=0x02) for i in range(25)])  # 25 本 → 10 本に収まり、15 本追い出し
    v = m.view()
    codes = {i.code for i in v.health.issues}
    assert "flow_table_full" in codes and v.flow_stats.evicted == 15


def test_concurrent_feeding_and_viewing_never_corrupts_or_loses_counts() -> None:
    m = LiveMonitor("x", wall_clock=False)
    sink = m.make_sink()
    frames = sample_frames()
    stop = threading.Event()
    problems: list[BaseException] = []
    seen: list[list[int]] = [[] for _ in range(3)]

    def viewer(mine: list[int]) -> None:
        try:
            while not stop.is_set():
                v = m.view()
                mine.append(v.stats.totals.packets)
                assert v.stats.packets_seen == v.stats.totals.packets + v.stats.late_dropped + v.stats.ignored_loopback_dup
                assert v.flow_stats.flows_active == v.flow_stats.flows_created - v.flow_stats.exported
        except BaseException as exc:  # noqa: BLE001
            problems.append(exc)

    threads = [threading.Thread(target=viewer, args=(mine,)) for mine in seen]
    for t in threads:
        t.start()
    for round_ in range(5):
        for i in range(0, len(frames), 16):
            sink.handle(FrameBatch(i, 0, 0, tuple(frames[i:i + 16])))
    stop.set()
    for t in threads:
        t.join(10)
    assert problems == []
    assert all(mine == sorted(mine) and mine for mine in seen)  # 各読み手から見て、数は減らない
    assert m.view().stats.totals.packets == 5 * EXPECTED and sink.stats().consumer_errors == {}


# ---------------------------------------------------------------- CLI: pcap 再生
def test_pcap_plain_output_ends_with_exact_totals(pcap: Path, capsys) -> None:
    code, out, err = run_cli(["--pcap", str(pcap), "--plain", "--interval", "0.05"], capsys)
    assert code == 0 and err == ""
    last = out.strip().splitlines()[-1]
    assert f"packets={EXPECTED}" in last and "health=OK" in last and last.startswith("2023-11-14T22:13:")
    assert all(line.count("\n") == 0 for line in out.splitlines())


def test_pcap_json_final_document(pcap: Path, capsys) -> None:
    code, out, _ = run_cli(["--pcap", str(pcap), "--json"], capsys)
    doc = json.loads(out.strip().splitlines()[-1])
    t = doc["stats"]["totals"]
    assert code == 0 and doc["finished"] is True
    assert t["tcp_packets"] == 390 and t["udp_packets"] == 40 and t["packets_in"] == 20 and t["packets_out"] == 410
    assert doc["stats"]["dns"]["queries"] == 20 and doc["stats"]["dns"]["nxdomain"] == 20
    assert {e["key"] for e in doc["stats"]["dns"]["top_queries"]} == {"host0.example.com", "host1.example.com", "host2.example.com"}
    assert doc["flows"]["created"] == doc["flows"]["active"] + doc["flows"]["exported"]
    assert doc["pipeline"]["frames_in"] == EXPECTED and doc["analysis"]["packets"] == EXPECTED
    assert doc["stats"]["top_sources"][0]["key"] == "10.0.0.1"


class Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_screen_mode_uses_the_alternate_screen_and_leaves_a_final_summary(pcap: Path, monkeypatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    out = Tty()
    args = live.build_parser().parse_args(["--pcap", str(pcap), "--interval", "0.05"])
    assert live.run(args, out=out) == 0
    text = out.getvalue()
    assert text.startswith("\x1b[?1049h\x1b[?25l") and "\x1b[?25h\x1b[?1049l" in text  # 入ったら必ず戻る
    final = text.split("\x1b[?25h\x1b[?1049l")[-1]
    assert "NetSentinel live" in final and f"合計 {EXPECTED:,} pkt" in final
    assert "入力終了" in final and "\x1b[32m" in final  # 色(健全性: 緑)
    assert "\x1b[?1049h" not in final


def test_color_never_and_no_color_env_disable_colors(pcap: Path, monkeypatch) -> None:
    out = Tty()
    live.run(live.build_parser().parse_args(["--pcap", str(pcap), "--color", "never"]), out=out)
    assert "\x1b[32m" not in out.getvalue()
    monkeypatch.setenv("NO_COLOR", "1")
    out = Tty()
    live.run(live.build_parser().parse_args(["--pcap", str(pcap)]), out=out)
    assert "\x1b[32m" not in out.getvalue()


def test_non_tty_defaults_to_plain(pcap: Path) -> None:
    out = io.StringIO()
    live.run(live.build_parser().parse_args(["--pcap", str(pcap)]), out=out)
    assert "\x1b" not in out.getvalue() and "health=OK" in out.getvalue()


def test_pcap_filter_and_loopback_iface(pcap: Path, capsys) -> None:
    code, out, _ = run_cli(["--pcap", str(pcap), "--json", "-f", "udp port 53"], capsys)
    doc = json.loads(out.strip().splitlines()[-1])
    assert code == 0 and doc["stats"]["totals"]["packets"] == 40 and doc["stats"]["totals"]["tcp_packets"] == 0
    # eth0 の IN 方向(DNS 応答 20 件)を数えない
    code, out, _ = run_cli(["--pcap", str(pcap), "--json", "--loopback-iface", "eth0"], capsys)
    doc = json.loads(out.strip().splitlines()[-1])
    assert code == 0 and doc["stats"]["totals"]["packets"] == EXPECTED - 20 and doc["stats"]["totals"]["packets_in"] == 0


def test_pcap_speed_and_duration_stop_a_slow_replay(pcap: Path, capsys) -> None:
    started = time.monotonic()
    code, out, _ = run_cli(["--pcap", str(pcap), "--plain", "--speed", "1", "--duration", "0.6", "--interval", "0.2"], capsys)
    assert code == 0 and 0.5 <= time.monotonic() - started < 6  # 20 秒ぶんの記録でも、0.6 秒で止まる
    last = out.strip().splitlines()[-1]
    assert 0 < int(last.split("packets=")[1].split()[0]) < EXPECTED


@pytest.mark.parametrize("extra,message", [
    (["--interval", "0"], "--interval"), (["--top", "0"], "--top"), (["--duration", "-1"], "--duration"),
    (["--speed", "0"], "--speed"), (["--speed", "2"], "--pcap"), ])
def test_invalid_arguments_are_clean_errors(pcap: Path, extra: list[str], message: str, capsys) -> None:
    argv = ["-i", "fake0", *extra] if message == "--pcap" else ["--pcap", str(pcap), *extra]
    code, out, err = run_cli(argv, capsys)
    assert code == 1 and message in err and "Traceback" not in err and out == ""


def test_missing_file_bad_filter_and_garbage_are_clean_errors(tmp_path: Path, pcap: Path, capsys) -> None:
    code, _, err = run_cli(["--pcap", str(tmp_path / "nope.pcap"), "--plain"], capsys)
    assert code == 1 and "エラー" in err and "Traceback" not in err
    code, _, err = run_cli(["--pcap", str(pcap), "-f", "tcp and and", "--plain"], capsys)
    assert code == 1 and "エラー" in err
    junk = tmp_path / "junk.pcap"
    junk.write_bytes(b"not a pcap file at all, just text")
    code, _, err = run_cli(["--pcap", str(junk), "--plain"], capsys)
    assert code == 1 and "エラー" in err and "Traceback" not in err


def test_source_selection_is_required_and_exclusive(pcap: Path) -> None:
    with pytest.raises(SystemExit) as e:
        live.main([])
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        live.main(["-i", "eth0", "--pcap", str(pcap)])
    assert e.value.code == 2


def test_unknown_loopback_interface_is_an_error(pcap: Path, capsys) -> None:
    code, _, err = run_cli(["-i", "fake0", "--loopback-iface", "definitely-not-an-iface0", "--run-dir", "/nonexistent"], capsys)
    assert code == 1 and "definitely-not-an-iface0" in err


def test_lo_is_automatically_treated_as_loopback() -> None:
    args = live.build_parser().parse_args(["-i", "lo"])
    assert live._loopback_ifindexes(args) == frozenset({socket.if_nametoindex("lo")})  # noqa: SLF001
    assert live._loopback_ifindexes(live.build_parser().parse_args(["-i", "eth0"])) == frozenset()  # noqa: SLF001


# ---------------------------------------------------------------- CLI: agent 経由(実際の IPC)
def agent_args(env, *extra: str, iface: str = "fake0") -> list[str]:
    return ["-i", iface, "--run-dir", str(env.run_dir), "--agent-uid", str(os.geteuid()), *extra]


def agent_state(env) -> str:
    with AgentClient(env.run_dir / "control.sock") as client:
        return client.status().state


def real_frames(n: int) -> list[RawFrame]:
    return [frame(time.time() + i * 1e-6, ab.tcp4_frame(b"y" * 100, flags=0x10, sport=50000 + i % 3, dport=443),
                  Direction.OUT if i % 2 else Direction.IN, ifindex=1) for i in range(n)]


def test_agent_live_counts_every_frame_and_stops_the_capture(make_env, capsys) -> None:
    env = make_env(engines=[FakeEngine(real_frames(600))], connect=False)
    code, out, err = run_cli(agent_args(env, "--plain", "--duration", "1.0", "--interval", "0.25"), capsys)
    lines = out.strip().splitlines()
    assert code == 0 and err == "" and len(lines) >= 3
    last = lines[-1]
    assert "packets=600 " in last and "drops_total=0" in last and "health=OK" in last and "flows=3" in last
    counts = [int(x.split("packets=")[1].split()[0]) for x in lines]
    assert counts == sorted(counts)  # 数は増える一方
    assert wait_for(lambda: agent_state(env) == "idle")  # 終了とともに agent のキャプチャも止まった


def test_agent_live_wall_clock_expires_old_flows(make_env, capsys) -> None:
    """壁時計で時間が進む: 過去(2023 年)のパケットのフローは、受け取った直後に無通信で期限切れになる。"""
    old = [frame(T0 + i * 0.001, ab.tcp4_frame(b"z", flags=0x10, sport=50000 + i, dport=443), ifindex=1) for i in range(5)]
    env = make_env(engines=[FakeEngine(old)], connect=False)
    code, out, _ = run_cli(agent_args(env, "--json", "--duration", "0.8", "--interval", "0.2"), capsys)
    doc = json.loads(out.strip().splitlines()[-1])
    assert code == 0 and doc["flows"]["created"] == 5 and doc["flows"]["exported"] == 5 and doc["flows"]["active"] == 0


def test_agent_rejection_exits_1_with_reason(make_env, capsys) -> None:
    env = make_env(connect=False)
    code, out, err = run_cli(agent_args(env, "--plain", iface="other0"), capsys)
    assert code == 1 and "not_allowed" in err and out == ""


def test_no_agent_fails_cleanly(tmp_path: Path, capsys) -> None:
    code, _, err = run_cli(["-i", "eth0", "--run-dir", str(tmp_path / "none"), "--plain"], capsys)
    assert code == 1 and "agent との通信に失敗" in err and "Traceback" not in err


def test_agent_dying_mid_run_still_prints_the_summary_and_exits_1(make_env, capsys) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    threading.Timer(0.5, env.server.close).start()
    code, out, err = run_cli(agent_args(env, "--json", "--duration", "10", "--interval", "0.2"), capsys)
    doc = json.loads(out.strip().splitlines()[-1])
    assert code == 1 and "途中で失敗" in err and doc["finished"] is True and doc["stats"]["totals"]["packets_in"] > 0
    assert doc["health"]["level"] == "CRITICAL" and "capture_down" in {i["code"] for i in doc["health"]["issues"]}


def test_sigint_stops_cleanly_and_restores_handlers(make_env, capsys) -> None:
    before = signal.getsignal(signal.SIGINT)
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    threading.Timer(0.5, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
    code, out, _ = run_cli(agent_args(env, "--plain", "--interval", "0.2"), capsys)
    assert code == 0 and "health=" in out.strip().splitlines()[-1]
    assert signal.getsignal(signal.SIGINT) == before
    assert wait_for(lambda: agent_state(env) == "idle")


def test_core_queue_overflow_is_visible_in_health(make_env, capsys, monkeypatch) -> None:
    """解析が遅くてキューが溢れたら、取りこぼしとして数えられ、画面(JSON)に出る。"""
    orig = AnalysisSink.handle
    slow_until = time.monotonic() + 1.0  # 止めるときにキューの残りを処理し切るのを待たされないよう、途中から普通の速さに戻す

    def slow(self, batch):
        if time.monotonic() < slow_until:
            time.sleep(0.05)
        return orig(self, batch)

    monkeypatch.setattr(AnalysisSink, "handle", slow)
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    code, out, _ = run_cli(agent_args(env, "--json", "--duration", "1.5", "--interval", "0.3"), capsys)
    doc = json.loads(out.strip().splitlines()[-1])
    assert code == 0 and doc["pipeline"]["frames_dropped"] > 0
    assert doc["health"]["total_drops"] >= doc["pipeline"]["frames_dropped"]
    codes = {i["code"] for i in doc["health"]["issues"]}
    assert "drops" in codes and doc["health"]["level"] in ("WARN", "CRITICAL")


# ---------------------------------------------------------------- 入口
def test_netsentinel_dispatches_subcommands(pcap: Path, capsys) -> None:
    assert entry.main(["live", "--pcap", str(pcap), "--plain"]) == 0
    assert "health=OK" in capsys.readouterr().out
    assert entry.main(["pcap", "info", str(pcap)]) == 0
    assert "フレーム数" in capsys.readouterr().out


def test_netsentinel_usage_and_unknown_command(capsys) -> None:
    assert entry.main([]) == 2 and "使い方" in capsys.readouterr().out
    assert entry.main(["--help"]) == 0
    capsys.readouterr()
    assert entry.main(["bogus"]) == 2 and "bogus" in capsys.readouterr().err


def test_live_uses_flow_stats_health_sections_of_the_config(pcap: Path, tmp_path: Path, capsys) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text("[flow]\nmax_flows = 3\nmax_unanswered = 3\n")
    code, out, _ = run_cli(["--pcap", str(pcap), "--json", "-c", str(cfg)], capsys)
    doc = json.loads(out.strip().splitlines()[-1])
    assert code == 0 and doc["flows"]["evicted"] > 0 and doc["flows"]["peak_active"] <= 3  # 設定の上限(3)が効いている
    code, out, _ = run_cli(["--pcap", str(pcap), "--json"], capsys)
    assert json.loads(out.strip().splitlines()[-1])["flows"]["evicted"] == 0  # 設定なしなら、既定の上限(十分大きい)
    code, _, err = run_cli(["--pcap", str(pcap), "--json", "-c", str(tmp_path / "missing.toml")], capsys)
    assert code == 1 and "Traceback" not in err


def test_live_asks_for_a_2048_byte_capture_by_default_but_pcaptool_record_keeps_the_agent_default() -> None:
    """監視(live / run)は 2048(長い DNS 名・TLS を読める)。pcaptool record は、ヘッダ中心の記録のまま(agent の既定 = 256)。"""
    from netsentinel.cli import pcaptool

    assert live.build_parser().parse_args(["-i", "eth0"]).snaplen == 2048
    assert live.build_parser().parse_args(["-i", "eth0", "--snaplen", "128"]).snaplen == 128
    assert pcaptool.build_parser().parse_args(["record", "-o", "x.pcap", "-i", "eth0"]).snaplen is None
