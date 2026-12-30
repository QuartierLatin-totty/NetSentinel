"""監視の中核: consumer 群(FlowTable / TrafficStats / DnsStats)と、健全性つきの「いまの状態」(MonitorView)。

`netsentinel live`(端末表示)と `netsentinel run`(サービス)の両方が使う。スレッドも端末も DB も持たない。
FlowTable などはスレッド安全ではないので、「パイプラインのスレッドが on_packets を呼ぶ間」と「読む側が見る間」を
同じ lock で分ける(`Monitor.lock`、`LockedConsumer`、`Monitor.locked()`)。
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from typing import Any

from netsentinel.analysis import AnalysisSink, AnalysisStats, DnsEventSource
from netsentinel.core.interfaces import FlowExporter
from netsentinel.core.models import Alert, FlowRecord, HealthReport, HostHourRow, PacketSummary, RawFrame, SeenRow, StatsSnapshot, TlsRow
from netsentinel.detect import DetectConfig, DetectionEngine, DetectStats
from netsentinel.flow import FlowConfig, FlowStats, FlowTable
from netsentinel.pipeline import Pipeline, PipelineStats
from netsentinel.stats import DnsStats, HealthConfig, HealthMonitor, HealthSample, StatsConfig, TrafficStats


RECENT_ALERTS_IN_VIEW = 20  # スナップショット(API・画面)に載せる、直近のアラートの数


@dataclass(frozen=True, slots=True)
class MonitorView:
    source: str  # "eth0" / "capture.pcap"
    elapsed_s: float
    stats: StatsSnapshot
    health: HealthReport
    flow_stats: FlowStats
    top_flows: tuple[FlowRecord, ...]
    pipeline: PipelineStats
    analysis: AnalysisStats
    detect: DetectStats | None = None  # 検知を使っていなければ None
    recent_alerts: tuple[Alert, ...] = ()  # 新しい順
    finished: bool = False  # 入力が尽きた(pcap の再生が終わった、など)
    notes: tuple[str, ...] = field(default=())


class LockedConsumer:
    """PacketConsumer の薄い包み: on_packets を lock の中で呼ぶ(表示側が同じ lock で読む)。

    forward_close=False なら close を中身に渡さない(最後の表示のために、フロー表をまだ空にしたくないとき)。
    """

    def __init__(self, inner: Any, lock: threading.Lock, *, forward_close: bool = True) -> None:
        self.inner, self._lock, self._forward_close = inner, lock, forward_close
        self.consumer_name = getattr(inner, "consumer_name", None) or type(inner).__name__

    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        with self._lock:
            self.inner.on_packets(frames, summaries)

    def close(self) -> None:
        if self._forward_close:
            with self._lock:
                self.inner.close()


def _tls_missed(tls: dict[str, int]) -> int:
    """TLS の ClientHello のうち、snaplen 以外の理由(続きが来ない・大きすぎる・上限超え)で読み切れなかった数。"""
    return tls.get("incomplete", 0) + tls.get("too_large", 0) + tls.get("dropped_full", 0) + tls.get("dropped_ooo", 0)


class Monitor:
    """consumer 群と、そこから MonitorView を作る部分。スレッドも端末も持たない(テストしやすい)。

    `netsentinel live`(端末表示)と `netsentinel run`(サービス)の両方が使う。

    「大きいフロー」の上位は全フローを走査するので(5 万本で約 60 ms。その間は解析スレッドが待たされる)、
    フローが TOP_FLOWS_BIG_TABLE 本を超えたら TOP_FLOWS_SLOW_S 秒に 1 回だけ更新する(それ以外の数字は毎回最新)。
    """

    TOP_FLOWS_BIG_TABLE = 5000
    TOP_FLOWS_SLOW_S = 5

    def __init__(self, source_name: str, *, loopback_ifindexes: frozenset[int] = frozenset(),
                 stats_config: StatsConfig | None = None, flow_config: FlowConfig | None = None,
                 health_config: HealthConfig | None = None, wall_clock: bool = True,
                 clock: Callable[[], int] = time.time_ns, top: int = 5,
                 flow_exporters: Sequence[FlowExporter] = (), detect_config: DetectConfig | None = None,
                 on_alert: Sequence[Callable[[Alert], None]] = (),
                 storage_probe: Callable[[], tuple[bool, bool, int]] | None = None,
                 capacity_probe: Callable[[], tuple[int | None, bool]] | None = None,
                 extra_disabled: Callable[[], tuple[str, ...]] | None = None,
                 history_rows: tuple[Sequence[SeenRow], Sequence[HostHourRow]] | None = None,
                 tls_rows: Sequence[TlsRow] | None = None) -> None:
        self.source_name = source_name
        self.lock = threading.Lock()
        scfg = stats_config or StatsConfig(loopback_ifindexes=loopback_ifindexes)
        fcfg = flow_config or FlowConfig(loopback_ifindexes=loopback_ifindexes)
        dcfg = detect_config
        # DNS は 1 パケット 1 回だけ解析して、統計と検知で共有する(IF の設定が食い違うときは共有せず、それぞれが従来どおりに読む)
        dns_events = DnsEventSource((53,), scfg.loopback_ifindexes) if scfg.loopback_ifindexes == loopback_ifindexes else None
        self.detect: DetectionEngine | None = (DetectionEngine(dcfg, on_alert=on_alert, loopback_ifindexes=loopback_ifindexes, dns_events=dns_events)
                                               if dcfg is not None and dcfg.enabled else None)
        if history_rows is not None and self.detect is not None and self.detect.history is not None:
            self.detect.history.load(*history_rows)  # 前の起動までの「初めて」の記録・1 時間の要約(再起動をまたいで学習を続ける)
        if tls_rows and self.detect is not None and self.detect.history is not None:
            self.detect.history.load_tls(tls_rows)  # 前の起動までの TLS クライアントの記録(JA4・SNI・宛先)
        self.flow = FlowTable([*flow_exporters, *([self.detect] if self.detect is not None else [])], fcfg)
        self._extra_disabled = extra_disabled  # () -> 止まっている部品の名前(対応マネージャなど、Monitor の外の部品)
        self._storage_probe = storage_probe  # () -> (down, enabled, lost): 保存層の状態を健全性に渡す
        self._capacity_probe = capacity_probe  # () -> (空きが少ないときの残り MB, 上限に収まらないか)
        self.traffic = TrafficStats(scfg)
        self.dns = DnsStats(scfg, events=dns_events)
        self.flow_max = fcfg.max_flows
        self.health = HealthMonitor(health_config)
        self.wall_clock = wall_clock  # True: 更新のたびに壁時計で時間を進める(流れているとき)。False: パケットの時刻だけ(再生)
        self._clock = clock
        self.top = top
        self.pipeline: Pipeline | None = None
        self.sink: AnalysisSink | None = None
        self.capture_alive = True
        self._started = clock()
        self._top_cache: tuple[int, tuple] | None = None
        self.consumers = [LockedConsumer(self.flow, self.lock, forward_close=False),
                          LockedConsumer(self.traffic, self.lock), LockedConsumer(self.dns, self.lock)]
        if self.detect is not None:  # 検知は、フロー表が閉じたあとの最後のフローも受けるので、close は finish() で行う
            self.consumers.append(LockedConsumer(self.detect, self.lock, forward_close=False))

    def make_sink(self) -> AnalysisSink:
        self.sink = AnalysisSink(self.consumers)
        return self.sink

    def view(self, *, seconds: int = 60, finished: bool = False, notes: tuple[str, ...] = ()) -> MonitorView:
        now = self._clock()
        pipeline = self.pipeline.stats() if self.pipeline else None
        analysis = self.sink.stats() if self.sink else None
        pipeline = pipeline or PipelineStats()
        analysis = analysis or AnalysisStats()
        with self.lock:
            if self.wall_clock:
                self.flow.tick(now)
                self.traffic.tick(now)
                self.dns.tick(now)
                if self.detect is not None:
                    self.detect.tick(now)
            snap = self.traffic.snapshot(seconds=seconds, minutes=0, top_n=self.top, dns=self.dns.snapshot(top_n=self.top))
            flow_stats = self.flow.stats()
            cache = self._top_cache
            slow = len(self.flow) > self.TOP_FLOWS_BIG_TABLE
            if cache is None or finished or (not slow) or now - cache[0] >= self.TOP_FLOWS_SLOW_S * 1_000_000_000:
                cache = self._top_cache = (now, tuple(self.flow.top(self.top, "bytes")))
            top_flows = cache[1]
        detect = self.detect.stats() if self.detect is not None else None
        st_down, st_enabled, st_lost = self._storage_probe() if self._storage_probe else (False, False, 0)
        low_disk_mb, over_limit = self._capacity_probe() if self._capacity_probe else (None, False)
        sample = HealthSample(
            storage_low_disk_mb=low_disk_mb, storage_over_limit=over_limit,
            frames_received=pipeline.frames_in, kernel_drops=pipeline.source.kernel_drops,
            agent_drops=pipeline.source.agent_drops, queue_drops=pipeline.frames_dropped,
            lost_batches=pipeline.source.lost_batches,
            component_errors=(sum(pipeline.sink_errors.values()) + sum(analysis.consumer_errors.values())
                              + sum(flow_stats.exporter_errors.values()) + (detect.errors if detect else 0)),
            disabled_components=(tuple(pipeline.disabled_sinks) + tuple(analysis.disabled_consumers) + tuple(flow_stats.disabled_exporters)
                                 + tuple(f"detect:{n}" for n in (detect.disabled if detect else ()))
                                 + (self._extra_disabled() if self._extra_disabled is not None else ())),
            internal_errors=analysis.internal_errors, flows_active=flow_stats.flows_active, flows_max=self.flow_max,
            flows_evicted=flow_stats.evicted, late_dropped=snap.late_dropped,
            capture_alive=self.capture_alive and pipeline.source.connected and pipeline.end_reason in ("", "exhausted", "stopped"),
            reconnects=pipeline.source.reconnects, storage_enabled=st_enabled, storage_down=st_down, storage_lost=st_lost,
            blind_inputs=sum(detect.blind.values()) if detect else 0,
            tls_truncated=detect.tls.get("truncated", 0) if detect else 0,
            tls_missed=_tls_missed(detect.tls) if detect else 0)
        # 健全性の時計: 流れているときは壁時計。再生のときはパケットの時刻(再生の速さに依らず、同じ判定になる)
        health = self.health.evaluate(sample, now if self.wall_clock else snap.now_ns)
        return MonitorView(source=self.source_name, elapsed_s=(now - self._started) / 1e9, stats=snap, health=health,
                        flow_stats=flow_stats, top_flows=top_flows, pipeline=pipeline, analysis=analysis,
                        detect=detect, recent_alerts=tuple(self.detect.recent(RECENT_ALERTS_IN_VIEW)) if self.detect is not None else (),
                        finished=finished, notes=notes)

    def set_local_networks(self, networks: Sequence[str]) -> None:
        """「内部」に足す範囲を、検知に渡す(パケットの処理と同じ排他で)。"""
        if self.detect is not None:
            with self.lock:
                self.detect.set_local_networks(networks)

    def locked(self) -> AbstractContextManager[Any]:
        """consumer の中身(FlowTable など)を直接読み書きするときの排他(`with monitor.locked(): …`)。"""
        return self.lock

    def finish(self) -> None:
        with self.lock:
            self.flow.close()
            if self.detect is not None:
                self.detect.close()
