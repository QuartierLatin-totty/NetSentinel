"""自プロセスの資源使用量(/proc から読む。標準ライブラリのみ・Linux 専用)。

長時間運転で見たいのは「メモリが増え続けていないか」「fd やスレッドが漏れていないか」「CPU を食いすぎていないか」。
`/status` と WebSocket のスナップショット(`service.process`)に載せ、`netsentinel soak` が時系列で記録する。
/proc が読めない環境(Linux 以外)では、取れた項目だけ返す(取れないものは None)。
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

_CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100


@dataclass(frozen=True, slots=True)
class ProcessStats:
    rss_bytes: int | None  # 常駐メモリ(いま)
    peak_rss_bytes: int | None  # 常駐メモリの最大(起動から)
    cpu_seconds: float | None  # user + system の累積 CPU 時間
    threads: int | None
    open_fds: int | None

    def to_dict(self) -> dict[str, int | float | None]:
        return asdict(self)


def _status_int(text: str, key: str) -> int | None:
    """"Key:   1234 kB" 形式の行の数値部分。"""
    for line in text.splitlines():
        if line.startswith(key + ":"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdecimal():
                return int(parts[1])
    return None


def parse_proc_status(text: str) -> tuple[int | None, int | None, int | None]:
    """/proc/self/status の本文 → (RSS バイト, ピーク RSS バイト, スレッド数)。"""
    rss, peak = _status_int(text, "VmRSS"), _status_int(text, "VmHWM")  # kB 単位
    return (rss * 1024 if rss is not None else None, peak * 1024 if peak is not None else None,
            _status_int(text, "Threads"))


def parse_proc_stat_cpu(text: str, clk_tck: int = _CLK_TCK) -> float | None:
    """/proc/self/stat の本文 → CPU 秒(utime + stime)。コマンド名に空白や ')' を含んでもよい作り。"""
    end = text.rfind(")")
    if end < 0:
        return None
    fields = text[end + 1:].split()  # state(3 番目)から始まる(')' の直後の空白は split が読み飛ばす)
    try:
        return (int(fields[11]) + int(fields[12])) / clk_tck  # utime=14 番目, stime=15 番目
    except (IndexError, ValueError):
        return None


def read_process_stats(proc: Path = Path("/proc/self")) -> ProcessStats:
    rss = peak = threads = None
    cpu = fds = None
    try:
        rss, peak, threads = parse_proc_status((proc / "status").read_text())
    except OSError:
        pass
    try:
        cpu = parse_proc_stat_cpu((proc / "stat").read_text())
    except OSError:
        pass
    try:
        fds = sum(1 for _ in (proc / "fd").iterdir())
    except OSError:
        pass
    return ProcessStats(rss, peak, cpu, threads, fds)


class ProcessSampler:
    """read_process_stats に「直近の CPU 使用率(%)」を足す。

    CPU 率は前回の基準点からの差で出す。基準点は min_interval_s 以上たってから更新する(`/status` と周期の公開が
    近接して呼ばれても、ごく短い区間の値でぶれないように)。1 コア 100% を 100 とする(2 コアなら最大 200)。
    """

    def __init__(self, proc: Path = Path("/proc/self"), clock: Callable[[], float] = time.monotonic,
                 min_interval_s: float = 1.0) -> None:
        self._proc, self._clock, self._min = proc, clock, min_interval_s
        self._base: tuple[float, float] | None = None
        self._cpu_percent: float | None = None
        self._lock = threading.Lock()  # API スレッドと主ループの両方から呼ばれる

    def sample(self) -> dict[str, int | float | None]:
        stats = read_process_stats(self._proc)
        now = self._clock()
        with self._lock:
            if stats.cpu_seconds is not None:
                if self._base is None:
                    self._base = (now, stats.cpu_seconds)
                elif now - self._base[0] >= self._min:
                    self._cpu_percent = round(max(0.0, (stats.cpu_seconds - self._base[1]) / (now - self._base[0]) * 100), 1)
                    self._base = (now, stats.cpu_seconds)
            return {**stats.to_dict(), "cpu_percent": self._cpu_percent}
