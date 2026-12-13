"""loadtest/soak.py と `netsentinel soak`: 記録・判定・実サービスに対する観測。"""

from __future__ import annotations

from pathlib import Path

import pytest
from api_helpers import TOKEN
from conftest import wait_for
from test_api_service import ENV, NOT_ROOT, api_cfg, api_of, pcap  # noqa: F401  (pcap は fixture)
from test_service import sqlite_cfg, start_service

from netsentinel.cli import soak as soak_cli
from netsentinel.loadtest.soak import (
    CSV_COLUMNS, Sample, SoakCriteria, analyze, http_fetcher, read_csv, run_soak, sample_from_snapshot, slope,
)
from netsentinel.service import Service

H = 3600.0


def series(n: int = 40, *, step: float = 300.0, rss0: float = 100.0, rss_per_h: float = 0.0, **kw) -> list[Sample]:
    """step 秒ごとの記録 n 件。RSS は rss0 から 1 時間あたり rss_per_h MB の直線で増える。"""
    out = []
    for i in range(n):
        t = i * step
        base = dict(elapsed_s=t, rss_mb=rss0 + rss_per_h * t / H, peak_rss_mb=rss0 + rss_per_h * t / H, cpu_percent=10.0,
                    threads=12, open_fds=30, frames_in=int(t * 100), health="OK")
        base.update({k: (v(i, t) if callable(v) else v) for k, v in kw.items()})
        out.append(Sample(**base))
    return out


# ---------------------------------------------------------------- slope
def test_slope_of_a_line_and_degenerate_inputs() -> None:
    assert slope([0, 1, 2, 3], [5, 7, 9, 11]) == pytest.approx(2.0)
    assert slope([0, 1, 2], [4, 4, 4]) == 0.0
    assert slope([1], [1]) == 0.0 and slope([], []) == 0.0
    assert slope([3, 3, 3], [1, 2, 3]) == 0.0  # x が一定なら傾きは定義できない


def test_slope_is_negative_for_a_decrease() -> None:
    assert slope([0, 1, 2], [9, 6, 3]) == pytest.approx(-3.0)


# ---------------------------------------------------------------- 判定
def test_flat_series_passes() -> None:
    r = analyze(series())
    assert r.ok and not r.problems and r.samples == 40 and r.rss_slope_mb_per_h == pytest.approx(0, abs=1e-9)
    assert "合格" in r.text() and "不合格" not in r.text()


def test_steady_leak_fails_on_memory() -> None:
    r = analyze(series(rss_per_h=50.0))
    assert not r.ok and any("メモリが増え続けている" in p for p in r.problems)
    assert r.rss_slope_mb_per_h == pytest.approx(50.0, rel=0.01) and r.rss_growth_mb > 30


def test_slow_creep_below_both_thresholds_passes() -> None:
    assert analyze(series(rss_per_h=5.0)).ok  # 傾き 5 MB/時間 < 10


def test_one_off_step_up_is_not_a_leak() -> None:
    """暖機のあとで 1 度だけ 80 MB 上がり、そのあとは平ら(キャッシュが育った等)。増加量は大きいが傾きは小さい → 合格。"""
    s = series(n=200, step=60.0, rss_mb=lambda i, t: 100.0 if t < 1000 else 180.0)
    r = analyze(s, criteria=SoakCriteria(warmup_s=600))
    assert r.rss_growth_mb == 80.0 and r.rss_slope_mb_per_h < 10 and r.ok


def test_growth_alone_or_slope_alone_does_not_fail() -> None:
    # 傾きは大きいが、増加量が小さい(短い記録で、傾きだけ大きく見える)
    s = series(n=6, step=60.0, rss_per_h=100.0)
    r = analyze(s, criteria=SoakCriteria(warmup_s=0))
    assert r.rss_slope_mb_per_h > 10 and r.rss_growth_mb < 30 and r.ok


def test_warmup_samples_are_excluded() -> None:
    s = series(n=40, step=300.0, rss_mb=lambda i, t: 500.0 - t * 0.2 if t < 600 else 100.0)  # 起動直後だけ大きい
    r = analyze(s, criteria=SoakCriteria(warmup_s=600))
    assert r.ok and r.rss_first_mb == 100.0 and r.rss_peak_mb == 100.0


def test_fd_and_thread_growth_fail() -> None:
    assert any("fd" in p for p in analyze(series(open_fds=lambda i, t: 30 + i)).problems)
    assert any("スレッド" in p for p in analyze(series(threads=lambda i, t: 12 + i)).problems)
    assert analyze(series(open_fds=lambda i, t: 30 + min(i, 8))).ok  # 許容(8)ちょうどは合格に近い範囲


def test_fd_growth_boundary_is_inclusive() -> None:
    s = series(n=10, step=300.0, open_fds=lambda i, t: 30 if t < 600 else 30 + (8 if t >= 2700 else 0))
    assert not any("fd" in p for p in analyze(s, criteria=SoakCriteria(warmup_s=600)).problems)
    s = series(n=10, step=300.0, open_fds=lambda i, t: 30 if t < 600 else 30 + (9 if t >= 2700 else 0))
    assert any("fd" in p for p in analyze(s, criteria=SoakCriteria(warmup_s=600)).problems)


def test_drops_are_judged_by_ratio() -> None:
    n = 40
    bad = series(n, kernel_drops=lambda i, t: i * 100)  # 100 / 30000 フレームごと ≈ 0.33%
    r = analyze(bad)
    assert not r.ok and any("取りこぼし" in p for p in r.problems) and r.drops == 39 * 100
    ok = series(n, kernel_drops=lambda i, t: i)  # 1 / 30000 ≈ 0.003%
    assert analyze(ok).ok
    # 3 種類(カーネル / agent / core キュー)を合算する
    r = analyze(series(n, kernel_drops=lambda i, t: i * 30, agent_drops=lambda i, t: i * 30, frames_dropped=lambda i, t: i * 30))
    assert r.drops == 39 * 90


def test_drop_ratio_is_drops_over_offered_frames() -> None:
    """分母は「届けようとした数」= core が受け取った分 + カーネル/agent で捨てた分(core のキュー溢れは受け取った分の中)。"""
    s = [Sample(elapsed_s=0.0, rss_mb=1.0), Sample(elapsed_s=10.0, rss_mb=1.0, frames_in=900, kernel_drops=60, agent_drops=40)]
    r = analyze(s)
    assert r.drops == 100 and r.drop_ratio == pytest.approx(100 / 1000)
    s = [Sample(elapsed_s=0.0, rss_mb=1.0), Sample(elapsed_s=10.0, rss_mb=1.0, frames_in=1000, frames_dropped=100)]
    assert analyze(s).drop_ratio == pytest.approx(100 / 1000)  # core の溢れは frames_in に含まれる(二重に足さない)


def test_thresholds_are_strict_greater_than() -> None:
    """基準ちょうどは合格(超えたら不合格)。測った値そのものを基準にして確かめる。"""
    leak = analyze(series(rss_per_h=50.0))
    exact = SoakCriteria(max_rss_slope_mb_per_h=leak.rss_slope_mb_per_h, max_rss_growth_mb=leak.rss_growth_mb)
    assert analyze(series(rss_per_h=50.0), criteria=exact).ok
    just_below = SoakCriteria(max_rss_slope_mb_per_h=leak.rss_slope_mb_per_h - 0.01, max_rss_growth_mb=leak.rss_growth_mb - 0.01)
    assert not analyze(series(rss_per_h=50.0), criteria=just_below).ok
    only_slope = SoakCriteria(max_rss_slope_mb_per_h=leak.rss_slope_mb_per_h, max_rss_growth_mb=leak.rss_growth_mb - 0.01)
    only_growth = SoakCriteria(max_rss_slope_mb_per_h=leak.rss_slope_mb_per_h - 0.01, max_rss_growth_mb=leak.rss_growth_mb)
    assert analyze(series(rss_per_h=50.0), criteria=only_slope).ok  # 片方が基準ちょうど(超えていない)なら不合格にしない
    assert analyze(series(rss_per_h=50.0), criteria=only_growth).ok
    d = series(kernel_drops=lambda i, t: i * 5)
    ratio = analyze(d).drop_ratio
    assert analyze(d, criteria=SoakCriteria(max_drop_ratio=ratio)).ok
    assert not analyze(d, criteria=SoakCriteria(max_drop_ratio=ratio * 0.99)).ok


def test_thread_growth_boundary_is_inclusive() -> None:
    def threads(extra: int) -> list[Sample]:
        return series(n=10, step=300.0, threads=lambda i, t: 12 if t < 600 else 12 + (extra if t >= 2700 else 0))
    crit = SoakCriteria(warmup_s=600)
    assert not any("スレッド" in p for p in analyze(threads(8), criteria=crit).problems)
    assert any("スレッド" in p for p in analyze(threads(9), criteria=crit).problems)


def test_drops_before_the_first_sample_are_not_counted() -> None:
    s = series(10, kernel_drops=1_000_000)  # 最初から大きいが増えない
    assert analyze(s).drops == 0 and analyze(s).ok


def test_critical_health_fails_and_warn_only_counts() -> None:
    r = analyze(series(health=lambda i, t: "CRITICAL" if i == 5 else ("WARN" if i == 6 else "OK")))
    assert r.critical_samples == 1 and r.warn_samples == 1 and any("CRITICAL" in p for p in r.problems)
    r = analyze(series(health=lambda i, t: "WARN"))
    assert r.ok and r.warn_samples == 40


def test_unreachable_api_rules() -> None:
    assert analyze(series(), unreachable=2, max_consecutive_unreachable=2).ok
    r = analyze(series(), unreachable=4, max_consecutive_unreachable=4)
    assert any("連続 4 回" in p for p in r.problems)
    r = analyze(series(), unreachable=1, max_consecutive_unreachable=1, ended_unreachable=True)
    assert any("終了時点" in p for p in r.problems)
    assert analyze(series(), max_consecutive_unreachable=3).ok  # 3 回ちょうどは許容


def test_too_few_samples_cannot_be_judged() -> None:
    assert any("2 件未満" in p for p in analyze(series(1)).problems)
    r = analyze([])
    assert not r.ok and r.samples == 0 and r.duration_s == 0


def test_no_traffic_is_a_note_not_a_failure() -> None:
    r = analyze(series(frames_in=0))
    assert r.ok and any("1 フレームも" in n for n in r.notes)


def test_single_sample_has_no_traffic_note_and_a_problem() -> None:
    r = analyze(series(1, frames_in=0))
    assert not any("1 フレームも" in n for n in r.notes) and any("2 件未満" in p for p in r.problems)


def test_sample_exactly_at_warmup_is_included() -> None:
    s = series(n=6, step=300.0, rss_mb=lambda i, t: {0: 999.0, 300: 888.0, 600: 100.0}.get(int(t), 100.0 + int(t) / 300))
    r = analyze(s, criteria=SoakCriteria(warmup_s=600))
    assert r.rss_first_mb == 100.0 and r.rss_peak_mb == 105.0  # 暖機の境目(600 秒)の記録から使う。それより前は使わない


def test_exactly_two_samples_after_warmup_falls_back_to_the_second_half() -> None:
    s = series(n=4, step=300.0, rss_mb=lambda i, t: 500.0 if t < 600 else 100.0)
    r = analyze(s, criteria=SoakCriteria(warmup_s=600))  # 暖機後は 600, 900 の 2 件だけ(3 件に満たない)
    assert any("暖機" in n for n in r.notes)


def test_fallback_uses_only_the_second_half_of_a_short_recording() -> None:
    s = series(n=10, step=10.0, rss_mb=lambda i, t: 900.0 if i < 5 else 100.0 + i)  # 前半は起動直後で大きい
    r = analyze(s, criteria=SoakCriteria(warmup_s=600))
    assert r.rss_first_mb == 105.0 and r.rss_peak_mb == 109.0


def test_peak_is_the_maximum_not_the_last_value() -> None:
    s = series(n=20, step=300.0, rss_mb=lambda i, t: 150.0 if i == 8 else 100.0)  # 途中で一瞬だけ高い
    r = analyze(s, criteria=SoakCriteria(warmup_s=600))
    assert r.rss_peak_mb == 150.0 and r.rss_growth_mb == 50.0


def test_short_recording_uses_second_half_and_says_so() -> None:
    r = analyze(series(n=10, step=10.0))  # 90 秒しかない(暖機 600 秒に届かない)
    assert any("暖機" in n for n in r.notes) and r.rss_first_mb is not None


def test_missing_rss_is_reported_not_crashed() -> None:
    r = analyze(series(rss_mb=None, peak_rss_mb=None, cpu_percent=None, threads=None, open_fds=None))
    assert r.ok and r.cpu_avg is None and any("RSS" in n for n in r.notes)
    assert "-" in r.text()


def test_cpu_stats_and_duration_and_evicted() -> None:
    r = analyze(series(cpu_percent=lambda i, t: float(i), flows_evicted=lambda i, t: i * 10))
    assert r.cpu_max == 39.0 and r.cpu_avg == pytest.approx(19.5) and r.evicted == 390
    assert r.duration_s == 39 * 300 and r.frames == 39 * 300 * 100


def test_report_text_lists_problems_and_verdict() -> None:
    text = analyze(series(rss_per_h=80.0)).text()
    assert "不合格:" in text and "判定: 不合格" in text and "MB/時間" in text


# ---------------------------------------------------------------- スナップショット → Sample, CSV
SNAP = {
    "time": "2026-12-03T01:02:03Z", "rate": {"pps": 812.5},
    "pipeline": {"frames_in": 5000, "frames_dropped": 3, "kernel_drops": 7, "agent_drops": 2, "queue_depth": 4},
    "flows": {"active": 321, "evicted": 9}, "health": {"level": "WARN"},
    "service": {"agent": "接続中", "storage": {"down": True, "lost": 11},
                "process": {"rss_bytes": 123_456_789, "peak_rss_bytes": 150_000_000, "cpu_percent": 12.5, "threads": 9, "open_fds": 33}},
}


def test_sample_from_snapshot_maps_every_field() -> None:
    s = sample_from_snapshot(12.34, SNAP)
    assert s == Sample(elapsed_s=12.3, time="2026-12-03T01:02:03Z", rss_mb=123.457, peak_rss_mb=150.0, cpu_percent=12.5, threads=9,
                       open_fds=33, frames_in=5000, pps=812.5, kernel_drops=7, agent_drops=2, frames_dropped=3, flows_active=321,
                       flows_evicted=9, queue_depth=4, health="WARN", storage_down=True, storage_lost=11, agent="接続中")


def test_sample_from_snapshot_tolerates_an_old_or_partial_snapshot() -> None:
    s = sample_from_snapshot(1.0, {})
    assert s.rss_mb is None and s.frames_in == 0 and s.health == "" and not s.storage_down


def test_csv_round_trip(tmp_path: Path) -> None:
    clock = _FakeClock()
    snaps = iter([SNAP, {}])
    res = run_soak(lambda: next(snaps), interval_s=1.0, duration_s=1.0, csv_path=tmp_path / "s.csv", clock=clock, sleep=clock.sleep)
    assert len(res.samples) == 2
    back = read_csv(tmp_path / "s.csv")
    assert back == res.samples and back[0].storage_down is True and back[1].rss_mb is None
    assert (tmp_path / "s.csv").read_text().splitlines()[0] == ",".join(CSV_COLUMNS)


class _FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


# ---------------------------------------------------------------- run_soak
def test_run_soak_samples_at_the_interval_until_duration() -> None:
    clock = _FakeClock()
    calls: list[float] = []

    def fetch() -> dict:
        calls.append(clock.t)
        return SNAP

    res = run_soak(fetch, interval_s=10.0, duration_s=50.0, clock=clock, sleep=clock.sleep)
    assert calls == [0.0, 10.0, 20.0, 30.0, 40.0, 50.0]  # 最後の記録は duration ちょうど
    assert res.unreachable == 0 and not res.ended_unreachable and [s.elapsed_s for s in res.samples] == calls


def test_run_soak_final_sample_lands_on_duration_when_interval_does_not_divide_it() -> None:
    clock = _FakeClock()
    calls: list[float] = []
    run_soak(lambda: calls.append(clock.t) or SNAP, interval_s=10.0, duration_s=25.0, clock=clock, sleep=clock.sleep)
    assert calls == [0.0, 10.0, 20.0, 25.0]


def test_run_soak_keeps_a_fixed_schedule_when_fetch_is_slow() -> None:
    clock = _FakeClock()
    calls: list[float] = []

    def slow() -> dict:
        calls.append(clock.t)
        clock.t += 3.0  # 取得に 3 秒かかる
        return SNAP

    run_soak(slow, interval_s=10.0, duration_s=30.0, clock=clock, sleep=clock.sleep)
    assert calls == [0.0, 10.0, 20.0, 30.0]  # 取得の時間ぶんずれていかない(固定の間隔)


def test_run_soak_counts_unreachable_and_recovers() -> None:
    clock = _FakeClock()
    plan = iter([True, False, False, True, False, True])

    def fetch() -> dict:
        if not next(plan):
            raise OSError("down")
        return SNAP

    res = run_soak(fetch, interval_s=1.0, duration_s=5.0, clock=clock, sleep=clock.sleep)
    assert res.unreachable == 3 and res.max_consecutive_unreachable == 2 and len(res.samples) == 3 and not res.ended_unreachable


def test_run_soak_reports_when_it_ends_unreachable() -> None:
    clock = _FakeClock()
    plan = iter([True, False, False])

    def fetch() -> dict:
        if not next(plan):
            raise OSError("down")
        return SNAP

    res = run_soak(fetch, interval_s=1.0, duration_s=2.0, clock=clock, sleep=clock.sleep)
    assert res.ended_unreachable and res.max_consecutive_unreachable == 2


def test_run_soak_keeps_what_it_has_on_ctrl_c(tmp_path: Path) -> None:
    clock = _FakeClock()
    n = [0]

    def fetch() -> dict:
        n[0] += 1
        if n[0] == 4:
            raise KeyboardInterrupt
        return SNAP

    res = run_soak(fetch, interval_s=1.0, duration_s=100.0, csv_path=tmp_path / "c.csv", clock=clock, sleep=clock.sleep)
    assert len(res.samples) == 3 and len(read_csv(tmp_path / "c.csv")) == 3  # 止めても、そこまでの記録は CSV に残っている


def test_run_soak_validates_arguments_and_calls_back() -> None:
    with pytest.raises(ValueError):
        run_soak(lambda: SNAP, interval_s=0, duration_s=1)
    with pytest.raises(ValueError):
        run_soak(lambda: SNAP, interval_s=1, duration_s=0)
    seen: list[Sample] = []
    clock = _FakeClock()
    run_soak(lambda: SNAP, interval_s=1.0, duration_s=2.0, clock=clock, sleep=clock.sleep, on_sample=seen.append)
    assert len(seen) == 3


def test_csv_is_flushed_per_sample(tmp_path: Path) -> None:
    clock = _FakeClock()
    sizes: list[int] = []

    def fetch() -> dict:
        sizes.append((tmp_path / "f.csv").stat().st_size)
        return SNAP

    run_soak(fetch, interval_s=1.0, duration_s=3.0, csv_path=tmp_path / "f.csv", clock=clock, sleep=clock.sleep)
    assert sizes[0] > 0 and sizes[1] > sizes[0] and sizes[3] > sizes[2]  # 次の取得の時点で、前の記録はもうファイルにある


# ---------------------------------------------------------------- 実サービスに対して
def test_http_fetcher_and_soak_against_a_live_service(pcap: Path, tmp_path: Path) -> None:  # noqa: F811
    cfg, _ = sqlite_cfg(tmp_path)
    svc = Service(api_cfg(cfg), env=ENV, pcap=pcap, speed=2, install_signals=False, euid=NOT_ROOT)
    t, result = start_service(svc)
    try:
        host, port = api_of(svc)
        assert wait_for(lambda: svc.hub.seq >= 2, 10)
        url = f"http://{host}:{port}"
        assert http_fetcher(url + "/", TOKEN)()["service"]["process"]["rss_bytes"] > 0  # 末尾の / があっても同じ
        data = http_fetcher(url, TOKEN)()
        proc = data["service"]["process"]
        assert proc["rss_bytes"] > 1_000_000 and data["pipeline"]["frames_in"] >= 0
        res = run_soak(http_fetcher(url, TOKEN), interval_s=0.2, duration_s=0.6, csv_path=tmp_path / "live.csv")
        assert len(res.samples) >= 3 and res.unreachable == 0
        report = analyze(res.samples, criteria=SoakCriteria(warmup_s=0))
        assert report.samples == len(res.samples) and report.rss_peak_mb and report.rss_peak_mb > 1
        with pytest.raises(OSError):  # 間違ったトークンは、OSError にそろえて報告される
            http_fetcher(url, "x" * 40)()
        with pytest.raises(OSError):
            http_fetcher("http://127.0.0.1:1", TOKEN, timeout=1)()
    finally:
        svc.request_stop()
        t.join(15)
    assert result == [0]


def test_cli_soak_end_to_end(pcap: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:  # noqa: F811
    cfg, _ = sqlite_cfg(tmp_path)
    svc = Service(api_cfg(cfg), env=ENV, pcap=pcap, speed=2, install_signals=False, euid=NOT_ROOT)
    t, result = start_service(svc)
    try:
        host, port = api_of(svc)
        assert wait_for(lambda: svc.hub.seq >= 2, 10)
        tok = tmp_path / "tok"
        tok.write_text(TOKEN + "\n")
        rc = soak_cli.main(["--url", f"http://{host}:{port}", "--token-file", str(tok), "--duration", "1s", "--interval", "0.3s",
                            "--warmup", "0s", "--csv", str(tmp_path / "o.csv")], env={})
        out = capsys.readouterr()
        assert rc == 0 and "判定: 合格" in out.out and "観測を始めます" in out.err and "RSS" in out.err
        assert len(read_csv(tmp_path / "o.csv")) >= 3
        rc = soak_cli.main(["--url", f"http://{host}:{port}", "--duration", "1s", "--interval", "0.5s", "-q"], env={"NETSENTINEL_API_TOKEN": TOKEN})
        out = capsys.readouterr()
        assert rc == 0 and out.err.count("RSS") == 0 and "判定" in out.out  # -q は途中経過を出さない
        assert soak_cli.main(["--analyze", str(tmp_path / "o.csv"), "--warmup", "0s"]) == 0
        # 観測そのものの判定が不合格なら、終了コードは 1(取りこぼし率の基準を、ありえない値にして確かめる)
        rc = soak_cli.main(["--url", f"http://{host}:{port}", "--token-file", str(tok), "--duration", "1s", "--interval", "0.5s",
                            "--max-drop-ratio", "-1", "-q"], env={})
        assert rc == 1 and "判定: 不合格" in capsys.readouterr().out
    finally:
        svc.request_stop()
        t.join(15)
    assert result == [0]


# ---------------------------------------------------------------- CLI の入力検査
@pytest.mark.parametrize(("text", "seconds"), [("90", 90), ("90s", 90), ("15m", 900), ("6h", 21600), ("2d", 172800), ("1.5h", 5400), (" 10S ", 10)])
def test_parse_duration(text: str, seconds: float) -> None:
    assert soak_cli.parse_duration(text) == seconds


@pytest.mark.parametrize("text", ["", "abc", "-5", "0", "0s", "5x", "1h30m", "1e3"])
def test_parse_duration_rejects(text: str) -> None:
    with pytest.raises(ValueError):
        soak_cli.parse_duration(text)


def test_parse_duration_allows_zero_only_when_asked() -> None:
    assert soak_cli.parse_duration("0s", allow_zero=True) == 0
    with pytest.raises(ValueError):
        soak_cli.parse_duration("-1s", allow_zero=True)


@pytest.mark.parametrize("argv", [["--duration", "x"], ["--interval", "0"], ["--warmup", "-1"], ["--bogus"]])
def test_cli_usage_errors(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert soak_cli.main(argv, env={}) == 2


def test_cli_requires_a_token(capsys: pytest.CaptureFixture[str]) -> None:
    assert soak_cli.main([], env={}) == 2
    assert "トークン" in capsys.readouterr().err


def test_cli_unreadable_token_file_and_csv(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert soak_cli.main(["--token-file", str(tmp_path / "nope")], env={}) == 2
    assert "トークンを読めません" in capsys.readouterr().err
    assert soak_cli.main(["--analyze", str(tmp_path / "nope.csv")]) == 2
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b\n1,2\n")
    assert soak_cli.main(["--analyze", str(bad)]) == 2
    assert "CSV を読めません" in capsys.readouterr().err


def test_cli_exit_3_when_the_api_is_unreachable(capsys: pytest.CaptureFixture[str]) -> None:
    assert soak_cli.main(["--url", "http://127.0.0.1:1", "--duration", "1s"], env={"NETSENTINEL_API_TOKEN": TOKEN}) == 3
    assert "接続できません" in capsys.readouterr().err


def test_cli_analyze_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import csv
    def write(name: str, samples: list[Sample]) -> Path:
        p = tmp_path / name
        with p.open("w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(CSV_COLUMNS)
            for s in samples:
                w.writerow(s.row())
        return p
    good = write("good.csv", series())
    leak = write("leak.csv", series(rss_per_h=60.0))
    assert soak_cli.main(["--analyze", str(good)]) == 0
    assert soak_cli.main(["--analyze", str(leak)]) == 1
    # 基準を緩めれば通る(--max-rss-slope / --max-rss-growth が効いている)
    assert soak_cli.main(["--analyze", str(leak), "--max-rss-slope", "1000"]) == 0
    assert soak_cli.main(["--analyze", str(leak), "--max-rss-growth", "100000"]) == 0
    assert "不合格" in capsys.readouterr().out
    drops = write("drops.csv", series(kernel_drops=lambda i, t: i * 100))
    assert soak_cli.main(["--analyze", str(drops)]) == 1
    assert soak_cli.main(["--analyze", str(drops), "--max-drop-ratio", "0.5"]) == 0


def test_http_fetcher_builds_the_endpoint_without_a_double_slash(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.request
    seen: list[tuple[str, str]] = []

    class Resp:
        def __enter__(self) -> "Resp":
            return self

        def __exit__(self, *a: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"data": {"x": 1}}'

    def fake(req, timeout):  # type: ignore[no-untyped-def]
        seen.append((req.full_url, req.get_header("Authorization")))
        return Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake)
    assert http_fetcher("http://h:1/", "tok")() == {"x": 1}
    assert http_fetcher("http://h:1", "tok")() == {"x": 1}
    assert seen == [("http://h:1/api/v1/snapshot", "Bearer tok")] * 2


def test_cli_passes_unreachable_counts_to_the_verdict(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from netsentinel.loadtest.soak import SoakResult
    ok = [Sample(elapsed_s=float(i * 10), rss_mb=100.0, frames_in=i * 100, health="OK") for i in range(5)]
    monkeypatch.setattr(soak_cli, "http_fetcher", lambda *a, **k: (lambda: {}))
    monkeypatch.setattr(soak_cli, "run_soak", lambda *a, **k: SoakResult(ok, 5, 4, False))
    assert soak_cli.main(["--duration", "1s"], env={"NETSENTINEL_API_TOKEN": TOKEN}) == 1
    assert "連続 4 回" in capsys.readouterr().out
    monkeypatch.setattr(soak_cli, "run_soak", lambda *a, **k: SoakResult(ok, 1, 1, True))
    assert soak_cli.main(["--duration", "1s"], env={"NETSENTINEL_API_TOKEN": TOKEN}) == 1
    assert "終了時点" in capsys.readouterr().out
    monkeypatch.setattr(soak_cli, "run_soak", lambda *a, **k: SoakResult(ok, 0, 0, False))
    assert soak_cli.main(["--duration", "1s"], env={"NETSENTINEL_API_TOKEN": TOKEN}) == 0


def test_line_formatting_handles_missing_values() -> None:
    assert "RSS" in soak_cli._line(Sample(elapsed_s=1.0))
    assert "123.4" in soak_cli._line(Sample(elapsed_s=1.0, rss_mb=123.4, health="OK"))
