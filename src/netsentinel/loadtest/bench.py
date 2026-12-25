"""合成トラフィックを Pipeline → AnalysisSink → FlowTable / TrafficStats / DnsStats に流し、
速さ・メモリ・保存則を測って判定する(`netsentinel bench`)。

agent と IPC は含まない(それは agent 側の測定。docs/performance.md)。core の解析がどこまで耐えるか、
そして「異常な入力でメモリが際限なく増えないか」を確かめるためのもの。

判定(problems が空なら合格)
  * 保存則: 流したフレーム数 == 解析したパケット数、frames_in == frames_out + frames_dropped
  * 上限: フロー数がいつでも max_flows 以下、応答なしフローが max_unanswered 以下
  * メモリ: 流し始めからの RSS 増加の最大値が max_rss_growth_mb 以内
  * 内部エラー・消費者のエラーが 0
"""

from __future__ import annotations

import dataclasses
import threading
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field

from netsentinel.config.schema import AppConfig
from netsentinel.core.errors import SourceExhausted
from netsentinel.core.models import FrameBatch, FrameSourceStats, RawFrame
from netsentinel.flow import FlowConfig
from netsentinel.loadtest.scenarios import SCENARIOS
from netsentinel.pipeline import Pipeline
from netsentinel.service.monitor import Monitor
from netsentinel.service.procstats import read_process_stats

BATCH = 256


class GeneratedSource:
    """イテレータから FrameBatch を作る FrameSource。バッチを作る時間(生成コスト)は別に測る。"""

    def __init__(self, frames: Iterator[RawFrame], batch: int = BATCH) -> None:
        self._it, self._batch = frames, batch
        self._seq = 0
        self._count = 0
        self.gen_seconds = 0.0

    def recv_batch(self, timeout: float | None = None) -> FrameBatch | None:  # noqa: ARG002
        t0 = time.perf_counter()
        chunk: list[RawFrame] = []
        for frame in self._it:
            chunk.append(frame)
            if len(chunk) >= self._batch:
                break
        self.gen_seconds += time.perf_counter() - t0
        if not chunk:
            raise SourceExhausted("合成フレームを流し終えました")
        self._seq += 1
        self._count += len(chunk)
        return FrameBatch(batch_seq=self._seq, kernel_drops=0, agent_drops=0, frames=tuple(chunk))

    def stats(self) -> FrameSourceStats:
        return FrameSourceStats(batches=self._seq, frames=self._count)

    def close(self) -> None:
        return None


@dataclass(slots=True)
class BenchResult:
    scenario: str
    frames: int
    seconds: float  # 全体の壁時計時間
    gen_seconds: float  # うち、フレームを作るのに使った時間
    analysed: int
    frames_dropped: int  # core の内部キューで捨てた数(block 方式なので 0 のはず)
    flows_peak: int
    unanswered_peak: int
    flows_max: int
    unanswered_max: int
    evicted: int
    rss_start_mb: float
    rss_peak_mb: float
    rss_growth_mb: float
    rss_drift_mb: float  # 後半の最大 RSS − 前半の最大 RSS(増え続けていれば正の大きな値)
    internal_errors: int
    consumer_errors: int
    virtual_seconds: float  # 流したトラフィックの(パケット時刻での)長さ
    problems: list[str] = field(default_factory=list)

    @property
    def pps(self) -> float:
        """解析の速さ(フレーム生成の時間を除く)。"""
        work = max(self.seconds - self.gen_seconds, 1e-9)
        return self.analysed / work

    @property
    def ok(self) -> bool:
        return not self.problems

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "pps": round(self.pps), "ok": self.ok}


def run_scenario(name: str, count: int, *, pps: int = 2000, flow_config: FlowConfig | None = None, profile: AppConfig | None = None,
                 max_rss_growth_mb: float = 200.0, max_rss_drift_mb: float = 30.0, max_rss_mb: float | None = None, sample_interval_s: float = 0.05,
                 detect: bool = True, tls: bool = True, ja4: bool = True, dns21: bool = True, **scenario_kwargs: object) -> BenchResult:
    if name not in SCENARIOS:
        raise ValueError(f"不明なシナリオ: {name!r}({', '.join(SCENARIOS)})")
    if count < 1:
        raise ValueError("count は 1 以上")
    base = profile or AppConfig()
    fcfg = flow_config or base.flow
    d = base.detect  # プロファイルの検知の設定(上限)に、試験のための on / off を重ねる
    monitor = Monitor(name, flow_config=fcfg, stats_config=base.stats, wall_clock=False,
                      detect_config=dataclasses.replace(d, enabled=detect, tls=dataclasses.replace(d.tls, enabled=tls), ja4=dataclasses.replace(d.ja4, enabled=tls and ja4),
                                                        dns_domain=dataclasses.replace(d.dns_domain, enabled=dns21), dns_server=dataclasses.replace(d.dns_server, enabled=dns21)))  # 既定は本番と同じ(検知あり)。--no-detect で、検知のコストを引いた値が分かる
    source = GeneratedSource(SCENARIOS[name](count, pps=pps, **scenario_kwargs))  # type: ignore[arg-type]
    pipeline = Pipeline(source, [monitor.make_sink()], queue_bytes=base.service.queue_mb * 1024 * 1024, overflow="block")
    monitor.pipeline = pipeline

    rss0 = read_process_stats().rss_bytes or 0
    peak_rss = rss0
    unanswered_peak = 0
    timeline: list[tuple[float, int]] = []
    stop = threading.Event()

    def sampler() -> None:
        nonlocal peak_rss, unanswered_peak
        while not stop.wait(sample_interval_s):
            rss = read_process_stats().rss_bytes or 0
            peak_rss = max(peak_rss, rss)
            timeline.append((time.perf_counter(), rss))
            with monitor.locked():
                unanswered_peak = max(unanswered_peak, monitor.flow.stats().flows_unanswered)

    th = threading.Thread(target=sampler, daemon=True)
    th.start()
    t0 = time.perf_counter()
    try:
        pstats = pipeline.run()
    finally:
        seconds = time.perf_counter() - t0
        stop.set()
        th.join(5)
    peak_rss = max(peak_rss, read_process_stats().rss_bytes or 0)
    with monitor.locked():
        fs = monitor.flow.stats()
    astats = monitor.sink.stats() if monitor.sink else None
    analysed = astats.packets if astats else 0
    consumer_errors = sum(astats.consumer_errors.values()) if astats else 0
    internal = astats.internal_errors if astats else 0

    res = BenchResult(
        scenario=name, frames=count, seconds=seconds, gen_seconds=source.gen_seconds, analysed=analysed,
        frames_dropped=pstats.frames_dropped, flows_peak=fs.peak_active, unanswered_peak=max(unanswered_peak, fs.flows_unanswered),
        flows_max=fcfg.max_flows, unanswered_max=fcfg.max_unanswered, evicted=fs.evicted,
        rss_start_mb=rss0 / 1e6, rss_peak_mb=peak_rss / 1e6, rss_growth_mb=(peak_rss - rss0) / 1e6, rss_drift_mb=_drift_mb(timeline, t0, t0 + seconds),
        internal_errors=internal, consumer_errors=consumer_errors,
        virtual_seconds=count / pps,
    )
    res.problems = judge(res, pstats.frames_in, pstats.frames_out, max_rss_growth_mb, max_rss_drift_mb, max_rss_mb=max_rss_mb)
    return res


def _drift_mb(timeline: list[tuple[float, int]], t0: float, t1: float) -> float:
    mid = (t0 + t1) / 2
    first = [r for t, r in timeline if t < mid]
    second = [r for t, r in timeline if t >= mid]
    return (max(second) - max(first)) / 1e6 if first and second else 0.0


def judge(res: BenchResult, frames_in: int, frames_out: int, max_rss_growth_mb: float,
          max_rss_drift_mb: float = 30.0, *, max_rss_mb: float | None = None) -> list[str]:
    problems: list[str] = []
    if frames_in != res.frames:
        problems.append(f"流したフレーム数と受け取った数が違う: {res.frames} / {frames_in}")
    if frames_in != frames_out + res.frames_dropped:
        problems.append(f"保存則が崩れている: in={frames_in} out={frames_out} dropped={res.frames_dropped}")
    if res.analysed != frames_out:
        problems.append(f"解析したパケット数が合わない: {res.analysed} / {frames_out}")
    if res.flows_peak > res.flows_max:
        problems.append(f"フロー数が上限を超えた: {res.flows_peak} > {res.flows_max}")
    if res.unanswered_peak > res.unanswered_max:
        problems.append(f"応答なしフローが上限を超えた: {res.unanswered_peak} > {res.unanswered_max}")
    if res.rss_growth_mb > max_rss_growth_mb:
        problems.append(f"メモリの増加が大きすぎる: +{res.rss_growth_mb:.0f} MB > {max_rss_growth_mb:.0f} MB")
    if max_rss_mb is not None and res.rss_peak_mb > max_rss_mb:
        problems.append(f"メモリ(RSS)のピークが目標を超えた: {res.rss_peak_mb:.0f} MB > {max_rss_mb:.0f} MB")
    if res.rss_drift_mb > max_rss_drift_mb:
        problems.append(f"後半でもメモリが増え続けている(リークの疑い): +{res.rss_drift_mb:.0f} MB > {max_rss_drift_mb:.0f} MB")
    if res.internal_errors:
        problems.append(f"解析器の内部エラー: {res.internal_errors}")
    if res.consumer_errors:
        problems.append(f"消費者のエラー: {res.consumer_errors}")
    return problems
