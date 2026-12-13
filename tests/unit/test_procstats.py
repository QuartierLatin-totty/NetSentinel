"""service/procstats.py: /proc の読み取りと CPU 率の計算。"""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from netsentinel.service.procstats import ProcessSampler, parse_proc_stat_cpu, parse_proc_status, read_process_stats

STATUS = """Name:\tpython3
Umask:\t0022
VmPeak:\t  200000 kB
VmHWM:\t   54321 kB
VmRSS:\t   43210 kB
Threads:\t7
SigQ:\t0/12345
"""


def test_parse_status_converts_kb_to_bytes_and_reads_threads() -> None:
    assert parse_proc_status(STATUS) == (43210 * 1024, 54321 * 1024, 7)


@pytest.mark.parametrize("text", ["", "garbage", "VmRSS:\tabc kB\nThreads:\t-\n", "VmRSS:\n"])
def test_parse_status_tolerates_missing_or_malformed_fields(text: str) -> None:
    assert parse_proc_status(text) == (None, None, None)


def test_parse_status_does_not_confuse_similar_keys() -> None:
    assert parse_proc_status("VmRSSX:\t5 kB\nXThreads:\t4\nVmHWM2:\t1 kB\n") == (None, None, None)


def stat_line(comm: str, utime: int, stime: int) -> str:
    # pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime ...
    fields = ["S", "1", "1", "1", "0", "-1", "4194304", "100", "0", "0", "0", str(utime), str(stime), "0", "0", "20"]
    return f"123 ({comm}) " + " ".join(fields) + "\n"


def test_parse_stat_cpu_seconds() -> None:
    assert parse_proc_stat_cpu(stat_line("python3", 250, 50), clk_tck=100) == 3.0


@pytest.mark.parametrize("comm", ["a b", "x) S 1 2 (y", "(((", "日本語"])
def test_parse_stat_handles_awkward_process_names(comm: str) -> None:
    assert parse_proc_stat_cpu(stat_line(comm, 100, 200), clk_tck=100) == 3.0


@pytest.mark.parametrize("text", ["", "no parens", "1 (x)", "1 (x) S 1 2", "1 (x) " + " ".join(["a"] * 20)])
def test_parse_stat_returns_none_when_unparseable(text: str) -> None:
    assert parse_proc_stat_cpu(text) is None


def test_read_process_stats_reflects_this_process() -> None:
    before = read_process_stats()
    assert before.rss_bytes and before.rss_bytes > 1_000_000
    assert before.peak_rss_bytes >= before.rss_bytes - 1_000_000
    assert before.threads >= 1 and before.open_fds >= 3
    ev = threading.Event()
    t = threading.Thread(target=ev.wait)
    t.start()
    r, w = os.pipe()
    try:
        after = read_process_stats()
        assert after.threads == before.threads + 1 and after.open_fds == before.open_fds + 2
    finally:
        os.close(r)
        os.close(w)
        ev.set()
        t.join()
    assert set(after.to_dict()) == {"rss_bytes", "peak_rss_bytes", "cpu_seconds", "threads", "open_fds"}


def test_read_process_stats_returns_nones_when_proc_is_unavailable(tmp_path: Path) -> None:
    s = read_process_stats(tmp_path / "nope")
    assert (s.rss_bytes, s.peak_rss_bytes, s.cpu_seconds, s.threads, s.open_fds) == (None,) * 5


def test_read_process_stats_from_a_fake_proc_dir(tmp_path: Path) -> None:
    (tmp_path / "status").write_text(STATUS)
    (tmp_path / "stat").write_text(stat_line("x", 100, 100))
    (tmp_path / "fd").mkdir()
    for i in range(5):
        (tmp_path / "fd" / str(i)).touch()
    s = read_process_stats(tmp_path)
    assert (s.rss_bytes, s.peak_rss_bytes, s.threads, s.open_fds) == (43210 * 1024, 54321 * 1024, 7, 5)
    assert s.cpu_seconds is not None and s.cpu_seconds > 0


class FakeClock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def proc_with_cpu(tmp_path: Path, ticks: int) -> Path:
    (tmp_path / "status").write_text(STATUS)
    (tmp_path / "stat").write_text(stat_line("x", ticks, 0))
    return tmp_path


def test_sampler_cpu_percent_is_computed_over_an_interval(tmp_path: Path) -> None:
    clock = FakeClock()
    sampler = ProcessSampler(proc_with_cpu(tmp_path, 0), clock, min_interval_s=1.0)
    assert sampler.sample()["cpu_percent"] is None  # 基準点が無い間は出さない
    clock.t += 10
    proc_with_cpu(tmp_path, 500)  # 10 秒で 5 秒ぶんの CPU = 50%(1 コア = 100)
    assert sampler.sample()["cpu_percent"] == pytest.approx(50.0, abs=1.0)
    clock.t += 10
    proc_with_cpu(tmp_path, 2500)  # 次の 10 秒で 20 秒 = 200%(複数コア)
    assert sampler.sample()["cpu_percent"] == pytest.approx(200.0, abs=2.0)


def test_sampler_ignores_calls_closer_than_min_interval(tmp_path: Path) -> None:
    clock = FakeClock()
    sampler = ProcessSampler(proc_with_cpu(tmp_path, 0), clock, min_interval_s=1.0)
    sampler.sample()
    clock.t += 5
    proc_with_cpu(tmp_path, 250)
    first = sampler.sample()["cpu_percent"]
    clock.t += 0.01  # 直後の再呼び出し(/status と周期の公開が近接)
    proc_with_cpu(tmp_path, 400)
    assert sampler.sample()["cpu_percent"] == first  # 短すぎる区間で値をぶらさない


def test_sampler_cpu_percent_never_negative_and_none_without_proc(tmp_path: Path) -> None:
    clock = FakeClock()
    sampler = ProcessSampler(proc_with_cpu(tmp_path, 1000), clock)
    sampler.sample()
    clock.t += 5
    proc_with_cpu(tmp_path, 10)  # カウンタが戻った(pid の再利用など)
    assert sampler.sample()["cpu_percent"] == 0.0
    assert ProcessSampler(tmp_path / "nope", clock).sample()["cpu_percent"] is None


def test_sampler_is_thread_safe() -> None:
    sampler = ProcessSampler(min_interval_s=0.0)
    errors: list[BaseException] = []

    def work() -> None:
        try:
            for _ in range(200):
                sampler.sample()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors


def test_sampler_updates_exactly_at_min_interval(tmp_path: Path) -> None:
    clock = FakeClock()
    sampler = ProcessSampler(proc_with_cpu(tmp_path, 0), clock, min_interval_s=1.0)
    sampler.sample()
    clock.t += 1.0  # ちょうど min_interval_s: 更新する(以上)
    proc_with_cpu(tmp_path, 50)
    assert sampler.sample()["cpu_percent"] == pytest.approx(50.0, abs=0.1)
    clock.t += 0.999  # 足りない: 前の値のまま
    proc_with_cpu(tmp_path, 500)
    assert sampler.sample()["cpu_percent"] == pytest.approx(50.0, abs=0.1)


def test_parse_stat_accepts_a_single_space_after_the_name_paren() -> None:
    # '(name)' の直後は 1 つの空白。state(3 番目)が先頭に来ること(ずれると utime / stime を取り違える)
    line = "1 (x) S " + " ".join(["0"] * 10 + ["11", "22"] + ["0"] * 3)  # fields[11]=11, fields[12]=22 → utime=11, stime=22
    assert parse_proc_stat_cpu(line, clk_tck=1) == 33.0
