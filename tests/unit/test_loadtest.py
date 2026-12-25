"""負荷試験の道具(合成フレーム・シナリオ・bench)と、それを使った「異常入力でも壊れない」ことの検証。

oracle は「流した数と解析した数が一致する(保存則)」「フロー表・統計が設定した上限を超えない」
「同じ seed なら同じ列」など、実装とは独立に言えること。
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest
from conftest import wait_for
from test_api_service import ENV, NOT_ROOT, api_cfg, api_of, get
from test_service import sqlite_cfg, start_service

from netsentinel.analysis import summarize
from netsentinel.cli import bench as bench_cli
from netsentinel.core.errors import SourceExhausted
from netsentinel.core.models import Direction, LinkType
from netsentinel.core.models.packet import TCP_ACK, TCP_SYN
from netsentinel.flow import FlowConfig
from netsentinel.loadtest import SCENARIOS, GeneratedSource, run_scenario
from netsentinel.loadtest import frames as fr
from netsentinel.loadtest.bench import BenchResult, judge
from netsentinel.pcap import PcapNgWriter
from netsentinel.pipeline import Pipeline
from netsentinel.service import Service
from netsentinel.service.monitor import Monitor

SMALL = FlowConfig(max_flows=500, max_unanswered=200)


# ---------------------------------------------------------------- 合成フレーム
def test_tcp_frame_is_parsed_back_exactly() -> None:
    from netsentinel.core.models import RawFrame
    data = fr.tcp_frame(fr.ip4(0x0A000001), fr.ip4(0xC0A80002), 40000, 443, fr.SYN | fr.ACK, b"hello", seq=7, ack=9)
    s = summarize(RawFrame(1, data, len(data), len(data), 1))
    assert (s.ip_version, s.proto, s.src_ip, s.dst_ip, s.sport, s.dport) == (4, 6, "10.0.0.1", "192.168.0.2", 40000, 443)
    assert s.tcp_flags == TCP_SYN | TCP_ACK and s.tcp_seq == 7 and s.tcp_ack == 9 and s.payload_len == 5
    assert s.flags == 0  # 壊れていない・切れていない


def test_udp_and_dns_frames_are_parsed_back() -> None:
    from netsentinel.core.models import RawFrame
    q = fr.dns_query(0xBEEF, "a1b2.example.com")
    data = fr.udp_frame(fr.ip4(0x0A000001), fr.ip4(0xC0A80035), 5555, 53, q)
    s = summarize(RawFrame(1, data, len(data), len(data), 1))
    assert (s.proto, s.sport, s.dport, s.payload_len) == (17, 5555, 53, len(q)) and s.flags == 0
    assert q[:2] == b"\xbe\xef" and b"\x04a1b2\x07example\x03com\x00" in q


def test_ip4_wraps_to_32_bits() -> None:
    assert fr.ip4(0x1_0A00_0001) == bytes([10, 0, 0, 1])


# ---------------------------------------------------------------- シナリオ
@pytest.mark.parametrize("name", list(SCENARIOS))
@pytest.mark.parametrize("count", [1, 7, 1000, 2501])
def test_scenario_yields_exactly_count_monotonic_valid_frames(name: str, count: int) -> None:
    frames = list(SCENARIOS[name](count, pps=1000))
    assert len(frames) == count
    ts = [f.ts_ns for f in frames]
    assert ts == sorted(ts) and len(set(ts)) == count  # 厳密に単調増加(仮想時間)
    assert all(f.wire_len == f.cap_len == len(f.data) and f.link_type is LinkType.ETHERNET and f.direction is Direction.OTHER for f in frames)
    flags = [summarize(f).flags for f in frames[:500]]
    assert not any(flags)  # 解析が「壊れている」とみなすフレームは 1 つも無い


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_scenarios_are_deterministic_and_seed_sensitive(name: str) -> None:
    a = [f.data for f in SCENARIOS[name](4000)]
    assert a == [f.data for f in SCENARIOS[name](4000)]
    if name not in ("scan",):  # scan は乱数を使わない(完全に決定的)
        assert a != [f.data for f in SCENARIOS[name](4000, seed=999)]


def test_virtual_clock_advances_by_one_over_pps() -> None:
    f = list(SCENARIOS["churn"](5, pps=1000, start_ns=10**18))
    assert [x.ts_ns - 10**18 for x in f] == [0, 10**6, 2 * 10**6, 3 * 10**6, 4 * 10**6]


def test_syn_flood_uses_many_distinct_spoofed_sources_and_only_syn() -> None:
    sums = [summarize(f) for f in SCENARIOS["syn_flood"](3000)]
    assert all(s.tcp_flags == TCP_SYN for s in sums)
    assert len({s.src for s in sums}) > 2900  # ほぼ全部が別の送信元


def test_scan_is_one_source_to_many_targets() -> None:
    sums = [summarize(f) for f in SCENARIOS["scan"](3000)]
    assert len({s.src for s in sums}) == 1 and len({(s.dst, s.dport) for s in sums}) > 2900


def _qname(data: bytes) -> str:
    q = data[14 + 20 + 8 + 12:]  # Ethernet + IPv4 + UDP + DNS ヘッダのあと
    labels, i = [], 0
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode())
        i += 1 + q[i]
    return ".".join(labels)


def test_dga_names_are_long_random_and_almost_all_distinct() -> None:
    names = [_qname(f.data) for f in SCENARIOS["dns_dga"](3000)]
    assert len(set(names)) >= 2990 and min(len(n) for n in names) >= 8 + 4  # 乱数部 8〜19 文字 + ".com" など


def test_churn_uses_many_distinct_source_ports_and_endpoints() -> None:
    sums = [summarize(f) for f in SCENARIOS["churn"](20_000)]
    assert len({s.sport for s in sums if s.tcp_flags == TCP_SYN}) > 1500  # 接続ごとに別のポート
    assert len({s.dport for s in sums}) >= 3  # 80 / 443 / 8080


def test_mixed_follows_the_stated_proportions() -> None:
    sums = [summarize(f) for f in SCENARIOS["mixed"](20_000)]
    udp = sum(1 for s in sums if s.proto == 17) / len(sums)
    assert 0.17 < udp < 0.23  # dns_dga の重み 20%
    syn_only = sum(1 for s in sums if s.tcp_flags == TCP_SYN and not s.src_ip.startswith("10.")) / len(sums)  # 偽装(ランダム)送信元の SYN
    assert 0.07 < syn_only < 0.13  # syn_flood の重み 10%


def test_dns_dga_names_are_unique_and_decodable() -> None:
    m = Monitor("x", wall_clock=False)
    Pipeline(GeneratedSource(SCENARIOS["dns_dga"](3000)), [m.make_sink()], overflow="block").run()
    snap = m.dns.snapshot(top_n=1)
    assert snap.queries == 3000 and snap.undecodable == 0


def test_steady_has_exactly_the_requested_number_of_flows_and_no_more() -> None:
    m = Monitor("x", flow_config=FlowConfig(max_flows=5000, max_unanswered=5000), wall_clock=False)
    Pipeline(GeneratedSource(SCENARIOS["steady"](20_000, flows=300)), [m.make_sink()], overflow="block").run()
    assert m.flow.stats().flows_created == 300 and m.flow.stats().evicted == 0


def test_churn_completes_connections_so_the_table_stays_small() -> None:
    m = Monitor("x", wall_clock=False)
    Pipeline(GeneratedSource(SCENARIOS["churn"](20_000, pps=1000)), [m.make_sink()], overflow="block").run()
    st = m.flow.stats()
    assert st.flows_created >= 2400 and st.exported > 0 and st.flows_active < st.flows_created


# ---------------------------------------------------------------- GeneratedSource
def test_generated_source_batches_and_exhausts() -> None:
    src = GeneratedSource(SCENARIOS["churn"](600), batch=256)
    sizes = []
    with pytest.raises(SourceExhausted):
        while True:
            b = src.recv_batch(0.1)
            assert b is not None
            sizes.append(len(b.frames))
    assert sizes == [256, 256, 88] and src.stats().frames == 600 and src.stats().batches == 3
    assert src.gen_seconds > 0
    src.close()


# ---------------------------------------------------------------- bench: 保存則と上限
@pytest.mark.parametrize("name", list(SCENARIOS))
def test_bench_conserves_frames_and_respects_flow_limits(name: str) -> None:
    res = run_scenario(name, 20_000, flow_config=SMALL)
    assert res.ok, res.problems
    assert res.analysed == res.frames == 20_000 and res.frames_dropped == 0
    assert res.flows_peak <= SMALL.max_flows and res.unanswered_peak <= SMALL.max_unanswered
    assert res.internal_errors == res.consumer_errors == 0
    assert res.pps > 0


def test_flood_beyond_table_limit_evicts_and_stays_bounded() -> None:
    res = run_scenario("syn_flood", 30_000, flow_config=SMALL)
    assert res.ok and res.evicted >= 30_000 - SMALL.max_flows  # 溢れた分は追い出して数える(黙って増やさない)
    assert res.flows_peak == SMALL.max_unanswered or res.flows_peak <= SMALL.max_flows


def test_established_flows_survive_a_syn_flood() -> None:
    """偽装 SYN の洪水で、成立済みの通信が追い出されない(max_unanswered の存在理由)。"""
    from itertools import chain
    cfg = FlowConfig(max_flows=1000, max_unanswered=300)
    m = Monitor("x", flow_config=cfg, wall_clock=False)
    est = SCENARIOS["steady"](3 * 100, flows=100, pps=100_000)  # 100 本のハンドシェイク完了済みフロー
    flood = SCENARIOS["syn_flood"](20_000, pps=100_000, start_ns=1_700_000_000 * 10**9 + 10**9)
    Pipeline(GeneratedSource(chain(est, flood)), [m.make_sink()], overflow="block").run()
    with m.locked():
        established = [f for f in m.flow.top(2000, "bytes") if f.client_ip.startswith("10.0.0.") and f.server_port == 443]
    assert sum(1 for f in established if f.packets >= 3) >= 100  # 100 本とも残っている
    assert m.flow.stats().flows_unanswered <= cfg.max_unanswered


def test_dga_flood_keeps_top_tables_bounded() -> None:
    """ユニークな名前が 6 万個来ても、上位集計が覚える種類数は設定した容量の 2 倍以内(窓の本数ぶんまで)。"""
    m = Monitor("x", wall_clock=False)
    cap = m.dns._cfg.top_capacity
    Pipeline(GeneratedSource(SCENARIOS["dns_dga"](60_000, pps=50_000)), [m.make_sink()], overflow="block").run()
    assert m.dns.snapshot(top_n=10).queries == 60_000  # 総数は正確
    ring = m.dns._queries._ring
    assert ring and all(len(counter) <= 2 * cap for _, counter in ring)


def test_run_scenario_never_drops_in_the_queue(monkeypatch: pytest.MonkeyPatch) -> None:
    """測定は「1 つも失わない」前提で判定するので、キューが満杯なら待つ(block)方式で動かす。"""
    from netsentinel.loadtest import bench as bench_mod
    seen: list[str] = []
    real = bench_mod.Pipeline

    def spy(*a, **k):  # type: ignore[no-untyped-def]
        seen.append(k.get("overflow", "?"))
        return real(*a, **k)

    monkeypatch.setattr(bench_mod, "Pipeline", spy)
    run_scenario("steady", 500)
    assert seen == ["block"]


def test_drift_is_second_half_peak_minus_first_half_peak() -> None:
    from netsentinel.loadtest.bench import _drift_mb
    t = [(0.0, 100_000_000), (1.0, 150_000_000), (2.0, 160_000_000), (3.0, 200_000_000)]
    assert _drift_mb(t, 0.0, 4.0) == 50.0  # 前半の最大 150 → 後半の最大 200
    assert _drift_mb([(0.0, 5), (1.0, 7)], 0.0, 100.0) == 0.0  # 後半の記録が無ければ 0(例外にしない)
    assert _drift_mb([(90.0, 5)], 0.0, 100.0) == 0.0 and _drift_mb([], 0.0, 1.0) == 0.0


def test_bench_rejects_bad_arguments() -> None:
    with pytest.raises(ValueError, match="不明なシナリオ"):
        run_scenario("nope", 10)
    with pytest.raises(ValueError, match="1 以上"):
        run_scenario("steady", 0)


# ---------------------------------------------------------------- judge(判定の網羅)
def _res(**kw) -> BenchResult:
    base = dict(scenario="x", frames=100, seconds=1.0, gen_seconds=0.5, analysed=100, frames_dropped=0, flows_peak=10,
                unanswered_peak=5, flows_max=100, unanswered_max=50, evicted=0, rss_start_mb=50.0, rss_peak_mb=60.0,
                rss_growth_mb=10.0, rss_drift_mb=0.0, internal_errors=0, consumer_errors=0, virtual_seconds=1.0)
    return BenchResult(**{**base, **kw})


def test_judge_accepts_a_clean_result() -> None:
    assert judge(_res(), 100, 100, 200.0, 30.0) == []


@pytest.mark.parametrize(("kw", "frames_in", "frames_out", "needle"), [
    ({}, 99, 99, "受け取った数"),
    ({}, 100, 90, "保存則"),
    ({}, 100, 110, "保存則"),  # 出た数が入った数より多いのもおかしい
    ({"analysed": 99}, 100, 100, "解析したパケット数"),
    ({"flows_peak": 101}, 100, 100, "フロー数が上限"),
    ({"unanswered_peak": 51}, 100, 100, "応答なしフロー"),
    ({"rss_growth_mb": 201.0}, 100, 100, "メモリの増加が大きすぎる"),
    ({"rss_drift_mb": 31.0}, 100, 100, "リーク"),
    ({"internal_errors": 1}, 100, 100, "内部エラー"),
    ({"consumer_errors": 2}, 100, 100, "消費者のエラー"),
])
def test_judge_flags_each_problem(kw: dict, frames_in: int, frames_out: int, needle: str) -> None:
    problems = judge(_res(**kw), frames_in, frames_out, 200.0, 30.0)
    assert any(needle in p for p in problems), problems


def test_judge_boundaries_are_inclusive() -> None:
    assert judge(_res(flows_peak=100, unanswered_peak=50, rss_growth_mb=200.0, rss_drift_mb=30.0), 100, 100, 200.0, 30.0) == []


def test_bench_result_pps_excludes_generation_time() -> None:
    assert _res(seconds=2.0, gen_seconds=1.0, analysed=1000).pps == 1000
    assert _res(seconds=1.0, gen_seconds=1.0, analysed=10).pps > 0  # ゼロ除算しない


# ---------------------------------------------------------------- CLI
def test_cli_bench_json_in_process(capsys: pytest.CaptureFixture[str]) -> None:
    rc = bench_cli.main(["-s", "churn,scan", "-n", "5000", "--max-flows", "1000", "--max-unanswered", "500", "--no-isolate", "--json"])
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert rc == 0 and [d["scenario"] for d in lines] == ["churn", "scan"] and all(d["ok"] and d["frames"] == 5000 for d in lines)


def test_cli_bench_table_and_failure_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert bench_cli.main(["-s", "steady", "-n", "3000", "--no-isolate"]) == 0
    out = capsys.readouterr().out
    assert "steady" in out and "OK" in out
    assert bench_cli.main(["-s", "steady", "-n", "3000", "--no-isolate", "--max-rss-growth-mb", "-1"]) == 1
    out = capsys.readouterr().out
    assert "NG" in out and "メモリの増加" in out


def test_cli_bench_runs_each_scenario_in_its_own_process(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    src = str(Path(__file__).resolve().parents[2] / "src")
    monkeypatch.setenv("PYTHONPATH", src)
    assert bench_cli.main(["-s", "churn", "-n", "4000", "--json"]) == 0
    d = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert d["scenario"] == "churn" and d["ok"]


def test_cli_bench_clamps_max_unanswered_to_max_flows(capsys: pytest.CaptureFixture[str]) -> None:
    # 既定の max-unanswered(50,000)が max-flows(100)より大きくても、設定エラーにならず動く
    assert bench_cli.main(["-s", "syn_flood", "-n", "1000", "--max-flows", "100", "--no-isolate", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["unanswered_max"] == 100


def test_cli_bench_rejects_a_child_that_exits_with_another_code(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    line = json.dumps(run_scenario("steady", 300).to_dict())
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 2, line + "\n", "usage"))
    assert bench_cli.main(["-s", "steady", "-n", "300"]) == 1  # 終了コード 2 は「使い方の誤り」: 結果として信用しない
    assert "終了コード 2" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["-s", "nope"], ["-s", ""], ["-n", "0"], ["--pps", "0"], ["--max-flows", "0"], ["--bogus"]])
def test_cli_bench_usage_errors(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert bench_cli.main(argv) == 2


def test_cli_bench_child_failure_is_reported(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 3, "", "boom"))
    assert bench_cli.main(["-s", "steady", "-n", "10"]) == 1
    assert "boom" in capsys.readouterr().err


def test_entry_point_dispatches_bench_and_soak(capsys: pytest.CaptureFixture[str]) -> None:
    from netsentinel.cli import netsentinel as entry
    assert entry.main(["bench", "-s", "steady", "-n", "2000", "--no-isolate", "--json"]) == 0
    assert entry.main(["soak", "--duration", "bogus"]) == 2
    capsys.readouterr()
    assert entry.main(["-h"]) == 0
    out = capsys.readouterr().out
    assert "bench" in out and "soak" in out


# ---------------------------------------------------------------- Service 全体での大量入力
@pytest.fixture(scope="module")
def big_pcap(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("big") / "big.pcapng"
    with PcapNgWriter(path) as w:
        for f in SCENARIOS["mixed"](60_000, pps=2000):
            w.write(f)
    return path


@pytest.fixture(scope="module")
def flood_pcap(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("flood") / "flood.pcapng"
    with PcapNgWriter(path) as w:
        for f in SCENARIOS["syn_flood"](80_000, pps=2000):  # 全部が別フロー → DB への書き込みが多い(約 8k 件/秒)
            w.write(f)
    return path


def test_service_imports_a_large_mixed_pcap_without_losing_anything(big_pcap: Path, tmp_path: Path) -> None:
    from test_service import read_db
    cfg, db = sqlite_cfg(tmp_path)
    svc = Service(cfg, pcap=big_pcap, install_signals=False, euid=NOT_ROOT)
    assert svc.run() == 0
    ws = svc.writer.stats()
    assert ws.dropped_flows == ws.rejected == ws.errors == ws.lost_on_close == 0 and not ws.down
    st = svc.monitor.flow.stats()
    assert ws.written_flows == st.exported  # フロー表が出したものが、全部 DB に書かれた
    assert svc.pipeline.stats().frames_in == 60_000 and svc.monitor.sink.stats().packets == 60_000
    assert read_db(db).runs()[0].end_reason == "exhausted"


def test_api_stays_responsive_while_a_large_replay_runs(flood_pcap: Path, tmp_path: Path) -> None:
    """DB への書き込みで詰まる全力の取り込み(約 10 秒)の間も、API が止まらず応答し続ける。

    解析スレッドと GIL を取り合うので、1 回の応答は数百 ms かかりうる。確かめたいのは「全体が固まらない」こと。"""
    cfg, _ = sqlite_cfg(tmp_path)
    svc = Service(api_cfg(cfg), env=ENV, pcap=flood_pcap, install_signals=False, euid=NOT_ROOT)
    t, result = start_service(svc)
    worst, ok, n = 0.0, True, 0
    try:
        api_of(svc)
        wait_for(lambda: svc.hub is not None and svc.hub.seq >= 1, 10)
        while t.is_alive() and n < 200:
            t0 = time.perf_counter()
            try:
                for path in ("/api/v1/status", "/api/v1/snapshot", "/api/v1/flows/active?limit=50"):
                    ok &= get(svc, path)[0] == 200
            except (OSError, AssertionError):
                break  # 再生が終わって API が閉じた(終了処理の最中)
            worst = max(worst, (time.perf_counter() - t0) / 3)
            n += 1
            time.sleep(0.02)
    finally:
        svc.request_stop()
        t.join(30)
    assert result == [0] and ok and n >= 5, (ok, n)
    assert worst < 1.0, f"API の応答が遅い: 最悪 {worst:.2f} 秒"


def test_service_shortens_the_gil_switch_interval_while_running_and_restores_it(big_pcap: Path, tmp_path: Path) -> None:
    import sys
    sys.setswitchinterval(0.0123)  # 他のテストが残した値に依存しない、判別できる値
    before = sys.getswitchinterval()
    cfg, _ = sqlite_cfg(tmp_path)
    seen: list[float] = []

    class Spy(Service):
        def _make_source(self, *a, **k):  # type: ignore[no-untyped-def]
            seen.append(sys.getswitchinterval())  # 取り込みを始める直前(try の中)
            return super()._make_source(*a, **k)

        def _shutdown(self, *a, **k):  # type: ignore[no-untyped-def]
            seen.append(sys.getswitchinterval())  # 終了処理の時点でも、まだ設定されている
            return super()._shutdown(*a, **k)

    svc = Spy(cfg, pcap=big_pcap, install_signals=False, euid=NOT_ROOT)
    assert svc.run() == 0
    from netsentinel.service.runner import SWITCH_INTERVAL_S
    assert SWITCH_INTERVAL_S == 0.001 and len(seen) == 2 and set(seen) == {SWITCH_INTERVAL_S}
    assert sys.getswitchinterval() == before  # 終わったら元に戻す(同じプロセスの他の処理に影響させない)


def test_service_restores_the_switch_interval_even_when_startup_fails(big_pcap: Path, tmp_path: Path) -> None:
    """API の起動に失敗する(try の中で落ちる)場合でも、切り替え間隔を元に戻す。"""
    import socket
    import sys
    from dataclasses import replace

    from netsentinel.config import ApiSection
    from netsentinel.core.errors import ApiError
    sys.setswitchinterval(0.0123)
    before = sys.getswitchinterval()
    blocker = socket.socket()
    blocker.bind(("127.0.0.1", 0))
    blocker.listen()
    try:
        cfg, _ = sqlite_cfg(tmp_path)
        cfg = replace(cfg, api=ApiSection(enabled=True, port=blocker.getsockname()[1]))
        with pytest.raises(ApiError):
            Service(cfg, env=ENV, pcap=big_pcap, install_signals=False, euid=NOT_ROOT).run()
    finally:
        blocker.close()
    assert sys.getswitchinterval() == before


def test_bench_runs_with_and_without_detection_and_the_json_flag_is_passed_to_children() -> None:
    from netsentinel.cli import bench as bench_cli

    with_det = run_scenario("syn_flood", 20_000, flow_config=SMALL)
    without = run_scenario("syn_flood", 20_000, flow_config=SMALL, detect=False)
    assert with_det.ok and without.ok and with_det.analysed == without.analysed  # 検知は読み取り専用: 解析した数は変わらない
    args = bench_cli.build_parser().parse_args(["--no-detect"])
    assert args.no_detect and not bench_cli.build_parser().parse_args([]).no_detect


# ---------------------------------------------------------------- Step 23: プロファイル・RSS の絶対値・サービス全体での測定
def test_judge_flags_the_absolute_rss_peak_only_when_a_limit_is_given() -> None:
    res = _res(rss_peak_mb=251.0)
    assert judge(res, 100, 100, 200.0, 30.0) == []  # 指定しなければ見ない(従来どおり)
    assert any("ピーク" in p for p in judge(res, 100, 100, 200.0, 30.0, max_rss_mb=250.0))
    assert judge(_res(rss_peak_mb=250.0), 100, 100, 200.0, 30.0, max_rss_mb=250.0) == []  # 境界は含む


def test_run_scenario_uses_the_profiles_queue_budget_and_flow_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    from netsentinel.config.profiles import profile_config
    from netsentinel.loadtest import bench as bench_mod
    seen: list[int | None] = []
    real = bench_mod.Pipeline

    def spy(*a, **k):  # type: ignore[no-untyped-def]
        seen.append(k.get("queue_bytes"))
        return real(*a, **k)

    monkeypatch.setattr(bench_mod, "Pipeline", spy)
    run_scenario("steady", 500)
    res = run_scenario("syn_flood", 3000, profile=profile_config("small"))
    assert seen == [16 * 1024 * 1024, 8 * 1024 * 1024]
    assert res.flows_max == 20_000 and res.unanswered_max == 10_000 and res.ok, res.problems


def test_cli_bench_profile_small_sets_the_flow_limits_and_explicit_flags_win(capsys: pytest.CaptureFixture[str]) -> None:
    assert bench_cli.main(["-s", "steady", "-n", "2000", "--profile", "small", "--no-isolate", "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert (d["flows_max"], d["unanswered_max"]) == (20_000, 10_000)
    assert bench_cli.main(["-s", "steady", "-n", "2000", "--profile", "small", "--max-flows", "5000", "--no-isolate", "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert (d["flows_max"], d["unanswered_max"]) == (5000, 5000)  # 応答なしの上限は、フロー表より大きくしない


def test_cli_bench_max_rss_mb_fails_when_the_peak_is_above_it(capsys: pytest.CaptureFixture[str]) -> None:
    assert bench_cli.main(["-s", "steady", "-n", "2000", "--no-isolate", "--max-rss-mb", "5"]) == 1
    assert "ピークが目標を超えた" in capsys.readouterr().out
    assert bench_cli.main(["-s", "steady", "-n", "2000", "--no-isolate", "--max-rss-mb", "5000"]) == 0


@pytest.mark.parametrize("argv", [["--profile", "huge"], ["--max-flows", "0"], ["--max-unanswered", "0"]])
def test_cli_bench_profile_and_limit_usage_errors(argv: list[str]) -> None:
    assert bench_cli.main(["-s", "steady", "-n", "10", "--no-isolate", *argv]) == 2


def test_service_bench_runs_the_real_service_and_stores_what_it_saw(tmp_path: Path) -> None:
    from netsentinel.loadtest.service_bench import run_service_scenario
    res = run_service_scenario("churn", 12_000)
    assert res.ok, res.problems
    assert res.analysed == res.frames == 12_000 and res.frames_dropped == 0
    assert res.rss_peak_mb > res.rss_start_mb > 0


def test_service_bench_saves_flows_to_sqlite(monkeypatch: pytest.MonkeyPatch) -> None:
    """DB への書き込み層まで通っていること(Monitor だけを測る bench では見えない部分)。TemporaryDirectory が消える前に、run の最後で数える。"""
    from netsentinel.config.schema import AppConfig
    from netsentinel.core.models import FlowQuery
    from netsentinel.loadtest import service_bench as sb
    from netsentinel.storage import SqlRepository, SqliteConnector
    seen: dict[str, int] = {}
    real = sb._SyntheticService.run

    def run(self):  # type: ignore[no-untyped-def]
        rc = real(self)
        repo = SqlRepository(SqliteConnector(self.cfg.storage.path))
        repo.migrate()
        seen["flows"] = len(repo.query_flows(FlowQuery(limit=10_000)))
        repo.close()
        return rc

    monkeypatch.setattr(sb._SyntheticService, "run", run)
    res = sb.run_service_scenario("churn", 12_000, base=AppConfig())
    assert res.ok and seen["flows"] != 0


def test_service_bench_rejects_bad_arguments() -> None:
    from netsentinel.loadtest.service_bench import run_service_scenario
    with pytest.raises(ValueError, match="不明なシナリオ"):
        run_service_scenario("nope", 10)
    with pytest.raises(ValueError, match="1 以上"):
        run_service_scenario("steady", 0)


def test_cli_bench_service_flag_is_passed_to_children_and_runs_in_process(capsys: pytest.CaptureFixture[str]) -> None:
    assert bench_cli.main(["-s", "churn", "-n", "6000", "--service", "--no-isolate", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    args = bench_cli.build_parser().parse_args(["--service", "--profile", "small", "--max-rss-mb", "100"])
    assert args.service and args.profile == "small" and args.max_rss_mb == 100.0


def test_saturate_touches_every_kind_of_traffic_that_fills_a_limit() -> None:
    frames = list(SCENARIOS["saturate"](300_000, pps=2000))
    sums = [summarize(f) for f in frames]
    protos = {s.proto for s in sums}
    assert protos == {6, 17}  # TCP と UDP(DNS)
    dns_clients = {s.src_ip for s in sums if s.proto == 17}
    assert len(dns_clients) > 1000  # 5,000 台からの DNS(dns_dga の既定の 20 台ではない)
    syn_only = {s.src_ip for s in sums if s.proto == 6 and s.tcp_flags == TCP_SYN}
    assert len(syn_only) > 10_000  # 偽装した送信元
    assert any(f.cap_len > 1400 for f in frames)  # 偽の ClientHello(大きいフレーム)も混ざる
