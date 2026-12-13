"""長時間運転(soak)の記録と判定。

稼働中のサービスの API(`/api/v1/snapshot`)を一定間隔で読み、資源の使用量と取りこぼしを CSV に記録する。
終わったら(または記録済みの CSV から)次の観点で合否を出す。

  * メモリ    : 暖機のあとの RSS の増え方(最小二乗の傾き MB/時間)と、暖機後の増加量。どちらも超えたら不合格
                (一方だけでは、ならし運転のゆらぎ・GC の山で誤判定するため)
  * fd・スレッド: 暖機後に増え続けていない(漏れていない)
  * 取りこぼし : カーネル + agent + core キューの合計が、受信フレーム数に対して許容率以内
  * 健全性    : CRITICAL になった記録が無い
  * 可用性    : API が応答しなかった連続回数が許容以内で、最後は応答している
トラフィックが流れていなかった(frames_in が増えていない)場合は、合否とは別に注意として出す。
"""

from __future__ import annotations

import csv
import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CSV_COLUMNS = ("elapsed_s", "time", "rss_mb", "peak_rss_mb", "cpu_percent", "threads", "open_fds", "frames_in", "pps",
               "kernel_drops", "agent_drops", "frames_dropped", "flows_active", "flows_evicted", "queue_depth", "health",
               "storage_down", "storage_lost", "agent")


@dataclass(frozen=True, slots=True)
class Sample:
    elapsed_s: float
    time: str = ""
    rss_mb: float | None = None
    peak_rss_mb: float | None = None
    cpu_percent: float | None = None
    threads: int | None = None
    open_fds: int | None = None
    frames_in: int = 0
    pps: float = 0.0
    kernel_drops: int = 0
    agent_drops: int = 0
    frames_dropped: int = 0
    flows_active: int = 0
    flows_evicted: int = 0
    queue_depth: int = 0
    health: str = ""
    storage_down: bool = False
    storage_lost: int = 0
    agent: str = ""

    def row(self) -> list[object]:
        return [getattr(self, c) if c != "storage_down" else int(self.storage_down) for c in CSV_COLUMNS]


def _mb(v: float | None) -> float | None:
    return None if v is None else round(v / 1e6, 3)


def sample_from_snapshot(elapsed_s: float, snap: dict[str, Any]) -> Sample:
    """API のスナップショット(`data` の中身)→ Sample。足りない項目は既定値(古い版の API でも読める)。"""
    svc = snap.get("service") or {}
    proc = svc.get("process") or {}
    pipe = snap.get("pipeline") or {}
    flows = snap.get("flows") or {}
    storage = svc.get("storage") or {}
    return Sample(
        elapsed_s=round(elapsed_s, 1), time=str(snap.get("time", "")), rss_mb=_mb(proc.get("rss_bytes")),
        peak_rss_mb=_mb(proc.get("peak_rss_bytes")), cpu_percent=proc.get("cpu_percent"), threads=proc.get("threads"),
        open_fds=proc.get("open_fds"), frames_in=int(pipe.get("frames_in", 0)), pps=float((snap.get("rate") or {}).get("pps", 0.0)),
        kernel_drops=int(pipe.get("kernel_drops", 0)), agent_drops=int(pipe.get("agent_drops", 0)),
        frames_dropped=int(pipe.get("frames_dropped", 0)), flows_active=int(flows.get("active", 0)),
        flows_evicted=int(flows.get("evicted", 0)), queue_depth=int(pipe.get("queue_depth", 0)),
        health=str((snap.get("health") or {}).get("level", "")), storage_down=bool(storage.get("down", False)),
        storage_lost=int(storage.get("lost", 0)), agent=str(svc.get("agent", "")))


def read_csv(path: Path) -> list[Sample]:
    samples: list[Sample] = []
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            def num(key: str, cast: Callable[[str], Any] = float) -> Any:
                v = row.get(key, "")
                return None if v in ("", None) else cast(v)
            samples.append(Sample(
                elapsed_s=float(row["elapsed_s"]), time=row.get("time", ""), rss_mb=num("rss_mb"), peak_rss_mb=num("peak_rss_mb"),
                cpu_percent=num("cpu_percent"), threads=num("threads", int), open_fds=num("open_fds", int),
                frames_in=int(row.get("frames_in") or 0), pps=float(row.get("pps") or 0), kernel_drops=int(row.get("kernel_drops") or 0),
                agent_drops=int(row.get("agent_drops") or 0), frames_dropped=int(row.get("frames_dropped") or 0),
                flows_active=int(row.get("flows_active") or 0), flows_evicted=int(row.get("flows_evicted") or 0),
                queue_depth=int(row.get("queue_depth") or 0), health=row.get("health", ""),
                storage_down=row.get("storage_down", "0") in ("1", "True", "true"), storage_lost=int(row.get("storage_lost") or 0),
                agent=row.get("agent", "")))
    return samples


def slope(xs: Sequence[float], ys: Sequence[float]) -> float:
    """最小二乗法の傾き(y / x)。点が 2 つ未満、または x が一定なら 0。"""
    n = len(xs)
    if n < 2:
        return 0.0
    mx, my = sum(xs) / n, sum(ys) / n
    var = sum((x - mx) ** 2 for x in xs)
    return 0.0 if var == 0 else sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True)) / var


@dataclass(frozen=True, slots=True)
class SoakCriteria:
    warmup_s: float = 600.0  # この時間までは、増え方の判定に使わない(起動直後の確保・キャッシュ)
    max_rss_slope_mb_per_h: float = 10.0
    max_rss_growth_mb: float = 30.0  # 暖機後の増加量(最初の暖機後の値 → 最大値)
    max_fd_growth: int = 8
    max_thread_growth: int = 8
    max_drop_ratio: float = 0.001  # 取りこぼし / 受信フレーム
    max_consecutive_unreachable: int = 3


@dataclass(slots=True)
class SoakReport:
    samples: int
    unreachable: int
    duration_s: float
    frames: int
    drops: int
    drop_ratio: float
    rss_first_mb: float | None
    rss_peak_mb: float | None
    rss_slope_mb_per_h: float
    rss_growth_mb: float
    cpu_avg: float | None
    cpu_max: float | None
    fds_growth: int
    threads_growth: int
    critical_samples: int
    warn_samples: int
    evicted: int
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def text(self) -> str:
        h = self.duration_s / 3600
        lines = [
            f"記録 {self.samples} 件 / {h:.2f} 時間(API 無応答 {self.unreachable} 回)",
            f"受信 {self.frames:,} フレーム / 取りこぼし {self.drops:,}(率 {self.drop_ratio:.4%})",
            f"RSS: 暖機後 {_f(self.rss_first_mb)} MB → 最大 {_f(self.rss_peak_mb)} MB(増加 {self.rss_growth_mb:+.1f} MB、傾き {self.rss_slope_mb_per_h:+.2f} MB/時間)",
            f"CPU: 平均 {_f(self.cpu_avg)} % / 最大 {_f(self.cpu_max)} %(1 コア = 100)",
            f"fd {self.fds_growth:+d} / スレッド {self.threads_growth:+d}(暖機後の増減)",
            f"健全性: WARN {self.warn_samples} 件 / CRITICAL {self.critical_samples} 件、フロー追い出し {self.evicted:,}",
        ]
        lines += [f"注意: {n}" for n in self.notes]
        lines += [f"不合格: {p}" for p in self.problems]
        lines.append("判定: " + ("合格" if self.ok else "不合格"))
        return "\n".join(lines)


def _f(v: float | None) -> str:
    return "-" if v is None else f"{v:.1f}"


def analyze(samples: Sequence[Sample], unreachable: int = 0, *, criteria: SoakCriteria | None = None,
            max_consecutive_unreachable: int = 0, ended_unreachable: bool = False) -> SoakReport:
    c = criteria or SoakCriteria()
    problems: list[str] = []
    notes: list[str] = []
    duration = samples[-1].elapsed_s - samples[0].elapsed_s if len(samples) > 1 else 0.0
    frames = samples[-1].frames_in - samples[0].frames_in if samples else 0
    kernel = (samples[-1].kernel_drops - samples[0].kernel_drops) if samples else 0
    agent = (samples[-1].agent_drops - samples[0].agent_drops) if samples else 0
    core = (samples[-1].frames_dropped - samples[0].frames_dropped) if samples else 0
    drops = kernel + agent + core
    # 率の分母は「届けようとしたフレーム」: core が受け取った分(frames_in。core キューの溢れはこの中に含まれる)に、
    # core まで届かなかった分(カーネル・agent で捨てた分)を足したもの
    offered = frames + kernel + agent
    ratio = drops / offered if offered > 0 else 0.0

    warm = [s for s in samples if s.elapsed_s >= c.warmup_s and s.rss_mb is not None]
    if len(warm) < 3:
        warm = [s for s in samples if s.rss_mb is not None][len(samples) // 2:]  # 短い記録: 後半だけ使う
        if samples:
            notes.append(f"暖機({c.warmup_s:.0f} 秒)より長い記録ではないので、後半だけでメモリの増え方を見た(参考値)")
    rss_slope = rss_growth = 0.0
    rss_first = rss_peak = None
    if len(warm) >= 3:
        rss_first = warm[0].rss_mb
        rss_peak = max(s.rss_mb for s in warm if s.rss_mb is not None)
        rss_slope = slope([s.elapsed_s / 3600 for s in warm], [s.rss_mb for s in warm if s.rss_mb is not None])
        rss_growth = rss_peak - (rss_first or 0.0)
        if rss_slope > c.max_rss_slope_mb_per_h and rss_growth > c.max_rss_growth_mb:
            problems.append(f"メモリが増え続けている(傾き {rss_slope:+.1f} MB/時間 > {c.max_rss_slope_mb_per_h}、増加 {rss_growth:+.1f} MB > {c.max_rss_growth_mb})")
    elif samples:
        notes.append("RSS の記録が足りないので、メモリの判定はできなかった")

    def growth(attr: str) -> int:
        vals = [getattr(s, attr) for s in warm if getattr(s, attr) is not None]
        return int(vals[-1] - vals[0]) if len(vals) >= 2 else 0

    fds_growth, threads_growth = growth("open_fds"), growth("threads")
    if fds_growth > c.max_fd_growth:
        problems.append(f"fd が増え続けている(+{fds_growth} > {c.max_fd_growth})")
    if threads_growth > c.max_thread_growth:
        problems.append(f"スレッドが増え続けている(+{threads_growth} > {c.max_thread_growth})")
    if ratio > c.max_drop_ratio:
        problems.append(f"取りこぼしが多い(率 {ratio:.4%} > {c.max_drop_ratio:.4%}、{drops:,} フレーム)")
    critical = sum(1 for s in samples if s.health == "CRITICAL")
    warn = sum(1 for s in samples if s.health == "WARN")
    if critical:
        problems.append(f"健全性が CRITICAL になった記録が {critical} 件ある")
    if max_consecutive_unreachable > c.max_consecutive_unreachable:
        problems.append(f"API が連続 {max_consecutive_unreachable} 回応答しなかった(許容 {c.max_consecutive_unreachable})")
    if ended_unreachable:
        problems.append("終了時点で API が応答していなかった(サービスが落ちた可能性)")
    if len(samples) < 2:
        problems.append("記録が 2 件未満で、判定できない")
    if len(samples) >= 2 and frames == 0:
        notes.append("記録の間に 1 フレームも増えていない(トラフィックが流れていないか、キャプチャが止まっている)")
    cpus = [s.cpu_percent for s in samples if s.cpu_percent is not None]
    return SoakReport(
        samples=len(samples), unreachable=unreachable, duration_s=duration, frames=frames, drops=drops, drop_ratio=ratio,
        rss_first_mb=rss_first, rss_peak_mb=rss_peak, rss_slope_mb_per_h=rss_slope, rss_growth_mb=rss_growth,
        cpu_avg=sum(cpus) / len(cpus) if cpus else None, cpu_max=max(cpus) if cpus else None,
        fds_growth=fds_growth, threads_growth=threads_growth, critical_samples=critical, warn_samples=warn,
        evicted=(samples[-1].flows_evicted - samples[0].flows_evicted) if samples else 0, problems=problems, notes=notes)


Fetch = Callable[[], dict[str, Any]]


def http_fetcher(url: str, token: str, *, timeout: float = 10.0) -> Fetch:
    """`/api/v1/snapshot` を読む関数。失敗は OSError(URLError・タイムアウト・JSON 不正を含む)にそろえる。"""
    endpoint = url.rstrip("/") + "/api/v1/snapshot"

    def fetch() -> dict[str, Any]:
        req = urllib.request.Request(endpoint, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                doc = json.loads(resp.read())
        except (urllib.error.URLError, ValueError, TimeoutError) as exc:
            raise OSError(str(exc)) from exc
        data = doc.get("data") if isinstance(doc, dict) else None
        if not isinstance(data, dict):
            raise OSError("スナップショットの形が想定と違います")
        return data
    return fetch


@dataclass(slots=True)
class SoakResult:
    samples: list[Sample]
    unreachable: int
    max_consecutive_unreachable: int
    ended_unreachable: bool


def run_soak(fetch: Fetch, *, interval_s: float, duration_s: float, csv_path: Path | None = None,
             clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
             on_sample: Callable[[Sample], None] | None = None) -> SoakResult:
    """duration_s 秒のあいだ、interval_s ごとに記録する。KeyboardInterrupt で途中終了しても、そこまでの記録を返す。"""
    if interval_s <= 0 or duration_s <= 0:
        raise ValueError("interval_s と duration_s は正の値")
    start = clock()
    samples: list[Sample] = []
    unreachable = consecutive = max_consecutive = 0
    ended_unreachable = False
    fh = csv_path.open("w", newline="", encoding="utf-8") if csv_path else None
    writer = csv.writer(fh) if fh else None
    try:
        if writer:
            writer.writerow(CSV_COLUMNS)
            fh.flush()  # type: ignore[union-attr]
        next_at = start
        while True:
            now = clock()
            elapsed = now - start
            try:
                s = sample_from_snapshot(elapsed, fetch())
                samples.append(s)
                consecutive, ended_unreachable = 0, False
                if writer and fh:
                    writer.writerow(s.row())
                    fh.flush()  # 途中で止まっても、ここまでは残す
                if on_sample:
                    on_sample(s)
            except OSError:
                unreachable += 1
                consecutive += 1
                max_consecutive = max(max_consecutive, consecutive)
                ended_unreachable = True
            if elapsed >= duration_s:
                break
            next_at += interval_s
            sleep(max(0.0, min(next_at, start + duration_s) - clock()))  # 最後の記録は、ちょうど duration_s 付近
    except KeyboardInterrupt:
        pass
    finally:
        if fh:
            fh.close()
    return SoakResult(samples, unreachable, max_consecutive, ended_unreachable)
