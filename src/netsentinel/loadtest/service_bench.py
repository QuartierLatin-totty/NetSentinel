"""合成トラフィックを、**本物の Service**(DB への保存・履歴・API・健全性つき)に流して、メモリを測る(`netsentinel bench --service`)。

`run_scenario`(bench.py)は解析の部分(Monitor)だけを測る。常駐サービスの RSS には、そのほかに
SQLite への書き込み層・「初めて」の記録の保存・API のスナップショット・対応マネージャが含まれる。
v1 の基準(定常 150 MB・ピーク 250 MB)は、それらを含めた値で確かめる必要がある。

取り込み元だけを合成のフレームに差し替える(pcap の再生と同じ扱い: 時計はパケットの時刻・溢れたら待つ・実機に触れない)。
Service のそれ以外の部分は、`netsentinel run --pcap` と同じコードが動く。
"""

from __future__ import annotations

import dataclasses
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from netsentinel.config.schema import ApiSection, AppConfig, LoggingSection
from netsentinel.loadtest.bench import BenchResult, GeneratedSource, _drift_mb, judge
from netsentinel.loadtest.scenarios import SCENARIOS
from netsentinel.service import Service
from netsentinel.service.procstats import read_process_stats

_TOKEN = "bench-" + "x" * 40  # ループバックの一時的な API のトークン(外には出ない・ファイルにも書かない)


class _SyntheticService(Service):
    """取り込み元を、合成フレームに差し替えた Service。"""

    def __init__(self, cfg: AppConfig, source: GeneratedSource, **kw: Any) -> None:
        super().__init__(cfg, **kw)
        self._synthetic = source

    def _make_source(self, loopback_names: set[str]) -> tuple[Any, Any]:  # noqa: ARG002
        return self._synthetic, None


def service_config(base: AppConfig, workdir: Path, *, api: bool = True) -> AppConfig:
    """計測用の設定: 設定(プロファイル)はそのまま、保存先を SQLite の一時ファイルに、API をループバックの空きポートにする。"""
    return dataclasses.replace(
        base,
        logging=LoggingSection(level="ERROR", stats_interval_s=0),
        storage=dataclasses.replace(base.storage, backend="sqlite", path=str(workdir / "bench.db"), flush_interval_s=min(base.storage.flush_interval_s, 2.0)),
        api=ApiSection(enabled=api, port=0, ui=True) if api else dataclasses.replace(base.api, enabled=False),
    )


def run_service_scenario(name: str, count: int, *, pps: int = 2000, base: AppConfig | None = None, max_rss_growth_mb: float = 200.0,
                         max_rss_drift_mb: float = 30.0, max_rss_mb: float | None = None, sample_interval_s: float = 0.05,
                         api: bool = True, **scenario_kwargs: object) -> BenchResult:
    if name not in SCENARIOS:
        raise ValueError(f"不明なシナリオ: {name!r}({', '.join(SCENARIOS)})")
    if count < 1:
        raise ValueError("count は 1 以上")
    with tempfile.TemporaryDirectory(prefix="netsentinel-bench-") as tmp:
        workdir = Path(tmp)
        stub = workdir / "stub.pcapng"  # Service は再生の対象として存在するファイルを要求する(中身は読まない)
        stub.touch()
        cfg = service_config(base or AppConfig(), workdir, api=api)
        source = GeneratedSource(SCENARIOS[name](count, pps=pps, **scenario_kwargs))  # type: ignore[arg-type]
        env = {"NETSENTINEL_API_TOKEN": _TOKEN}
        service = _SyntheticService(cfg, source, pcap=stub, env=env, install_signals=False, euid=lambda: 1000)

        rss0 = read_process_stats().rss_bytes or 0
        peak_rss = rss0
        timeline: list[tuple[float, int]] = []
        unanswered_peak = 0
        stop = threading.Event()

        def sampler() -> None:
            nonlocal peak_rss, unanswered_peak
            while not stop.wait(sample_interval_s):
                rss = read_process_stats().rss_bytes or 0
                peak_rss = max(peak_rss, rss)
                timeline.append((time.perf_counter(), rss))
                mon = service.monitor
                if mon is not None:
                    with mon.locked():
                        unanswered_peak = max(unanswered_peak, mon.flow.stats().flows_unanswered)

        th = threading.Thread(target=sampler, daemon=True)
        th.start()
        t0 = time.perf_counter()
        try:
            service.run()
        finally:
            seconds = time.perf_counter() - t0
            stop.set()
            th.join(5)
        peak_rss = max(peak_rss, read_process_stats().rss_bytes or 0)
        mon, pipe = service.monitor, service.pipeline
        assert mon is not None and pipe is not None
        pstats = pipe.stats()
        with mon.locked():
            fs = mon.flow.stats()
        astats = mon.sink.stats() if mon.sink else None
        res = BenchResult(
            scenario=name, frames=count, seconds=seconds, gen_seconds=source.gen_seconds, analysed=astats.packets if astats else 0,
            frames_dropped=pstats.frames_dropped, flows_peak=fs.peak_active, unanswered_peak=max(unanswered_peak, fs.flows_unanswered),
            flows_max=cfg.flow.max_flows, unanswered_max=cfg.flow.max_unanswered, evicted=fs.evicted,
            rss_start_mb=rss0 / 1e6, rss_peak_mb=peak_rss / 1e6, rss_growth_mb=(peak_rss - rss0) / 1e6, rss_drift_mb=_drift_mb(timeline, t0, t0 + seconds),
            internal_errors=astats.internal_errors if astats else 0, consumer_errors=sum(astats.consumer_errors.values()) if astats else 0,
            virtual_seconds=count / pps,
        )
        res.problems = judge(res, pstats.frames_in, pstats.frames_out, max_rss_growth_mb, max_rss_drift_mb, max_rss_mb=max_rss_mb)
        return res
