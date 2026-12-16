"""DetectionEngine: 検知器をまとめ、重複の抑制・許可リスト・隔離・配信を行う(PacketConsumer + FlowExporter)。

    AnalysisSink ──on_packets──▶ ┐                         ┌─▶ 保存(StorageWriter.add_alert)
    FlowTable ────on_flow──────▶ ├─ DetectionEngine ─ emit ─┼─▶ ログ(WARNING)
    Service ──tick──────────────▶ ┘   (重複抑制・許可リスト)  └─▶ 直近のアラート(画面・API 用)

方針
  * **検知器の失敗で、取り込みを止めない**: 例外は検知器ごとに隔離して数える。連続して失敗する検知器は外し(`disabled`)、
    健全性に出す(「見えていない」ことに気づけるように)。
  * **同じ警告で埋めない**: (検知器, 種類, 送信元, 宛先) が同じアラートは cooldown の間 1 回だけ。抑制した数は、次のアラートの
    `details["suppressed"]` に載せる。ただし重大度が上がったときは、cooldown 中でも出す(「重大になった」を見逃さない)。
  * 許可リストのアドレスが送信元か宛先のアラートは出さない(数だけ数える)。
  * 呼び出しは、Monitor の lock の中(解析スレッド)で行われる。直近のアラートと統計だけ、別スレッドからも読めるよう小さな lock で守る。
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from collections import OrderedDict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from netsentinel.analysis.dns_events import DnsEventSource
from netsentinel.core.models import Alert, DnsEvent, FlowRecord, PacketSummary, RawFrame, Severity
from netsentinel.detect.base import DetectContext, Detector
from netsentinel.detect.config import DetectConfig
from netsentinel.detect.netset import PRIVATE_NETWORKS, parse_set

log = logging.getLogger("netsentinel.detect")

MAX_CONSECUTIVE_ERRORS = 5
_NS = 1_000_000_000
_SUPPRESSED_MAX = 1_000_000_000  # 抑制数の表示の上限(桁あふれ防止ではなく、見た目)


@dataclass(frozen=True, slots=True)
class DetectStats:
    alerts: int = 0
    by_detector: dict[str, int] = field(default_factory=dict)
    suppressed_cooldown: int = 0
    suppressed_allowlist: int = 0
    errors: int = 0  # 検知器が出した例外の累計
    sink_errors: int = 0  # アラートの配信先(保存など)が出した例外の累計
    disabled: tuple[str, ...] = ()
    tracked: dict[str, int] = field(default_factory=dict)  # 検知器ごとの、覚えている状態の数
    detectors: tuple[str, ...] = ()  # 動いている検知器
    blind: dict[str, int] = field(default_factory=dict)  # 検知器ごとの、切れていて読めなかった入力の累計

    def to_dict(self) -> dict[str, Any]:
        return {"alerts": self.alerts, "by_detector": dict(self.by_detector), "suppressed_cooldown": self.suppressed_cooldown,
                "suppressed_allowlist": self.suppressed_allowlist, "errors": self.errors, "sink_errors": self.sink_errors,
                "disabled": list(self.disabled), "tracked": dict(self.tracked), "detectors": list(self.detectors), "blind": dict(self.blind)}


def build_detectors(cfg: DetectConfig, emit: Callable[[Alert], None], ctx: DetectContext) -> list[Detector]:
    """設定で有効な検知器を作る。"""
    from netsentinel.detect.badip import BadIpDetector  # noqa: PLC0415
    from netsentinel.detect.beacon import BeaconDetector  # noqa: PLC0415
    from netsentinel.detect.dns import DnsAnomalyDetector  # noqa: PLC0415
    from netsentinel.detect.portscan import PortScanDetector  # noqa: PLC0415
    from netsentinel.detect.synflood import SynFloodDetector  # noqa: PLC0415

    out: list[Detector] = []
    if cfg.port_scan.enabled:
        out.append(PortScanDetector(cfg.port_scan, emit, ctx))
    if cfg.syn_flood.enabled:
        out.append(SynFloodDetector(cfg.syn_flood, emit, ctx))
    if cfg.dns.enabled:
        out.append(DnsAnomalyDetector(cfg.dns, emit, ctx))
    if cfg.beacon.enabled:
        out.append(BeaconDetector(cfg.beacon, emit, ctx))
    if cfg.bad_ip.enabled and cfg.bad_ip.files:
        out.append(BadIpDetector(cfg.bad_ip, emit, ctx))
    return out


class DetectionEngine:
    consumer_name = "DetectionEngine"
    exporter_name = "DetectionEngine"

    def __init__(self, cfg: DetectConfig | None = None, *, on_alert: Sequence[Callable[[Alert], None]] = (),
                 loopback_ifindexes: frozenset[int] = frozenset(), detectors: Sequence[Detector] | None = None,
                 dns_events: DnsEventSource | None = None) -> None:
        """dns_events: DnsStats と共有する DnsEventSource(同じパケットの DNS を 1 回だけ解析する)。省略すると自分用を作る。"""
        self.cfg = cfg or DetectConfig()
        self._sinks = list(on_alert)
        self._allow = parse_set(self.cfg.allowlist)
        home = parse_set(self.cfg.home_nets or PRIVATE_NETWORKS)
        self.ctx = DetectContext(home=home, loopback_ifindexes=loopback_ifindexes)
        self._lock = threading.Lock()  # recent / 統計(読む側が別スレッドのため)
        self._recent: deque[Alert] = deque(maxlen=self.cfg.recent_max)
        self._last: OrderedDict[tuple[str, str, str, str, str], tuple[int, Severity, int]] = OrderedDict()  # key → (ts, 重大度, 抑制数)
        self._cooldown: dict[str, float] = {}
        self._key_dst: dict[str, bool] = {}
        self._alerts = 0
        self._by_detector: dict[str, int] = {}
        self._sup_cool = self._sup_allow = self._errors = self._sink_errors = 0
        self._consecutive: dict[str, int] = {}
        self._disabled: set[str] = set()
        self._logged_error: set[str] = set()
        self._dets: list[Detector] = list(detectors) if detectors is not None else build_detectors(self.cfg, self._emit, self.ctx)
        for d in self._dets:
            self._cooldown[d.name] = d.cooldown_s
            self._key_dst[d.name] = d.key_by_dst
        self._dns_events = dns_events if dns_events is not None else DnsEventSource((53,), loopback_ifindexes)
        self._pkt = [d for d in self._dets if d.wants_packets]
        self._evt = [d for d in self._dets if d.wants_events]
        self._flow = [d for d in self._dets if d.wants_flows]
        self._closed = False

    # ------------------------------------------------------------ 検知器 → 配信
    def _emit(self, alert: Alert) -> None:
        if self._allow.count and (_packed(alert.src) in self._allow or _packed(alert.dst) in self._allow):
            with self._lock:
                self._sup_allow += 1
            return
        cooldown_ns = int(self._cooldown.get(alert.detector, 300.0) * _NS)
        key = alert.key if self._key_dst.get(alert.detector, True) else (alert.detector, alert.kind, alert.src, "", alert.subject)
        with self._lock:
            prev = self._last.get(key)
            if prev is not None and abs(alert.ts_ns - prev[0]) < cooldown_ns and alert.severity <= prev[1]:
                self._last[key] = (prev[0], prev[1], min(prev[2] + 1, _SUPPRESSED_MAX))
                self._sup_cool += 1
                return
            pending = prev[2] if prev is not None else 0
            self._last[key] = (alert.ts_ns, alert.severity, 0)
            self._last.move_to_end(key)
            while len(self._last) > self.cfg.max_cooldown_keys:
                self._last.popitem(last=False)
            if pending:
                alert = _with_details(alert, suppressed=pending)
            self._recent.append(alert)
            self._alerts += 1
            self._by_detector[alert.detector] = self._by_detector.get(alert.detector, 0) + 1
        log.warning("検知 [%s/%s %s] %s", alert.detector, alert.kind, alert.severity.name, alert.message,
                    extra={"fields": {"detector": alert.detector, "kind": alert.kind, "severity": alert.severity.name,
                                      "src": alert.src, "dst": alert.dst}})
        for sink in self._sinks:
            try:
                sink(alert)
            except Exception:  # noqa: BLE001 - 配信先の失敗で、検知を止めない
                with self._lock:
                    self._sink_errors += 1
                log.exception("アラートの配信先が失敗しました")

    def _guard(self, det: Detector, fn: Callable[..., None], *args: Any) -> None:
        if det.name in self._disabled:
            return
        try:
            fn(*args)
        except Exception:  # noqa: BLE001 - 検知器の不具合で、取り込みを止めない
            n = self._consecutive.get(det.name, 0) + 1
            self._consecutive[det.name] = n
            with self._lock:
                self._errors += 1
            if det.name not in self._logged_error:
                self._logged_error.add(det.name)
                log.exception("検知器 %s が例外を出しました", det.name)
            if n >= MAX_CONSECUTIVE_ERRORS:
                with self._lock:
                    self._disabled.add(det.name)
                log.error("検知器 %s は失敗が続いたので停止しました(以降、この種類の検知はされません)", det.name)
        else:
            self._consecutive[det.name] = 0

    # ------------------------------------------------------------ PacketConsumer / FlowExporter
    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        for d in self._pkt:
            self._guard(d, d.on_packets, frames, summaries)
        if self._evt:  # DNS は、ここで 1 回だけ読む(DnsStats と共有していれば、すでに読んだ結果を使う)
            events = self._dns_events.events(frames, summaries)
            if events:
                self.on_events(events)

    def on_events(self, events: Sequence[DnsEvent]) -> None:
        for d in self._evt:
            self._guard(d, d.on_events, events)

    def on_flow(self, record: FlowRecord) -> None:
        for d in self._flow:
            self._guard(d, d.on_flow, record)

    def tick(self, now_ns: int) -> None:
        for d in self._dets:
            self._guard(d, d.tick, now_ns)
        with self._lock:  # cooldown を十分に過ぎた記録を捨てる(メモリの上限の補助)
            horizon = max(self._cooldown.values(), default=300.0) * 2 * _NS
            while self._last:
                key, (ts, _sev, _n) = next(iter(self._last.items()))
                if now_ns - ts <= horizon:
                    break
                del self._last[key]

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for d in self._dets:
            self._guard(d, d.close)

    # ------------------------------------------------------------ 参照(別スレッドからも)
    def recent(self, limit: int | None = None) -> list[Alert]:
        """新しい順。"""
        with self._lock:
            items = list(self._recent)
        items.reverse()
        return items if limit is None else items[:limit]

    def stats(self) -> DetectStats:
        with self._lock:
            return DetectStats(
                alerts=self._alerts, by_detector=dict(self._by_detector), suppressed_cooldown=self._sup_cool,
                suppressed_allowlist=self._sup_allow, errors=self._errors, sink_errors=self._sink_errors,
                disabled=tuple(sorted(self._disabled)), tracked={d.name: d.tracked() for d in self._dets},
                detectors=tuple(d.name for d in self._dets if d.name not in self._disabled),
                blind={d.name: d.blind for d in self._dets if d.blind})


def _with_details(alert: Alert, **extra: Any) -> Alert:
    return replace(alert, details={**alert.details, **extra})


def _packed(text: str) -> bytes:
    try:
        return ipaddress.ip_address(text).packed
    except ValueError:
        return b""
