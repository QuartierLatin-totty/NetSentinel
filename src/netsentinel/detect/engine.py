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
from netsentinel.analysis.tls_events import TlsEventSource
from netsentinel.core.models import MAX_SUPPRESSIONS, Alert, Confidence, DnsEvent, FlowRecord, HostHourRow, PacketSummary, RawFrame, SeenRow, Severity, Suppression, TlsRow
from netsentinel.detect.aggregate import FeatureAggregator
from netsentinel.detect.base import DetectContext, Detector
from netsentinel.detect.config import DetectConfig
from netsentinel.detect.history import HostHistory, is_special_addr
from netsentinel.detect.netset import PRIVATE_NETWORKS, HomeNets, ip_text, parse_set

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
    suppressed_fp: int = 0  # 誤検知として記録された規則(Step 22)に当てはまって、出さなかった数
    suppression_rules: int = 0  # いま効いている規則の数
    errors: int = 0  # 検知器が出した例外の累計
    sink_errors: int = 0  # アラートの配信先(保存など)が出した例外の累計
    disabled: tuple[str, ...] = ()
    tracked: dict[str, int] = field(default_factory=dict)  # 検知器ごとの、覚えている状態の数
    detectors: tuple[str, ...] = ()  # 動いている検知器
    blind: dict[str, int] = field(default_factory=dict)  # 検知器ごとの、切れていて読めなかった入力の累計
    history: dict[str, int] = field(default_factory=dict)  # 「初めて」の記録・学習の状況(Step 18)。無効なら空
    tls: dict[str, int] = field(default_factory=dict)  # TLS の ClientHello の抽出の累計(Step 19。件数・読めなかった理由別・いま覚えている数)。無効なら空

    def to_dict(self) -> dict[str, Any]:
        return {"alerts": self.alerts, "by_detector": dict(self.by_detector), "suppressed_cooldown": self.suppressed_cooldown,
                "suppressed_allowlist": self.suppressed_allowlist, "suppressed_fp": self.suppressed_fp,
                "suppression_rules": self.suppression_rules, "errors": self.errors, "sink_errors": self.sink_errors,
                "disabled": list(self.disabled), "tracked": dict(self.tracked), "detectors": list(self.detectors), "blind": dict(self.blind),
                "history": dict(self.history), "tls": dict(self.tls)}


def build_detectors(cfg: DetectConfig, emit: Callable[[Alert], None], ctx: DetectContext) -> list[Detector]:
    """設定で有効な検知器を作る。"""
    from netsentinel.detect.badip import BadIpDetector  # noqa: PLC0415
    from netsentinel.detect.badname import BadNameDetector  # noqa: PLC0415
    from netsentinel.detect.baseline import BaselineDetector  # noqa: PLC0415
    from netsentinel.detect.beacon import BeaconDetector  # noqa: PLC0415
    from netsentinel.detect.connfail import ConnFailDetector  # noqa: PLC0415
    from netsentinel.detect.dns import DnsAnomalyDetector  # noqa: PLC0415
    from netsentinel.detect.dnsdomain import DnsDomainDetector  # noqa: PLC0415
    from netsentinel.detect.dnsserver import DnsServerDetector  # noqa: PLC0415
    from netsentinel.detect.fanout import FanoutDetector  # noqa: PLC0415
    from netsentinel.detect.ja4 import Ja4Detector  # noqa: PLC0415
    from netsentinel.detect.longconn import LongConnDetector  # noqa: PLC0415
    from netsentinel.detect.oddpackets import OddPacketDetector  # noqa: PLC0415
    from netsentinel.detect.portscan import PortScanDetector  # noqa: PLC0415
    from netsentinel.detect.synflood import SynFloodDetector  # noqa: PLC0415
    from netsentinel.detect.volume import VolumeDetector  # noqa: PLC0415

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
    if cfg.bad_name.enabled and cfg.bad_name.files:
        out.append(BadNameDetector(cfg.bad_name, emit, ctx))
    if cfg.fanout.enabled:
        out.append(FanoutDetector(cfg.fanout, emit, ctx))
    if cfg.conn_fail.enabled:
        out.append(ConnFailDetector(cfg.conn_fail, emit, ctx))
    if cfg.volume.enabled:
        out.append(VolumeDetector(cfg.volume, emit, ctx))
    if cfg.long_conn.enabled:
        out.append(LongConnDetector(cfg.long_conn, emit, ctx))
    if cfg.odd_packets.enabled:
        out.append(OddPacketDetector(cfg.odd_packets, emit, ctx))
    if cfg.baseline.enabled and cfg.history.enabled:
        out.append(BaselineDetector(cfg.baseline, emit, ctx))
    if cfg.ja4.enabled and cfg.tls.enabled:
        out.append(Ja4Detector(cfg.ja4, emit, ctx))
    if cfg.dns_domain.enabled:
        out.append(DnsDomainDetector(cfg.dns_domain, emit, ctx))
    if cfg.dns_server.enabled:
        out.append(DnsServerDetector(cfg.dns_server, emit, ctx))
    return out


def _needs_features(cfg: DetectConfig) -> bool:
    return any(c.enabled for c in (cfg.fanout, cfg.conn_fail, cfg.volume))


class DetectionEngine:
    consumer_name = "DetectionEngine"
    exporter_name = "DetectionEngine"

    def __init__(self, cfg: DetectConfig | None = None, *, on_alert: Sequence[Callable[[Alert], None]] = (),
                 loopback_ifindexes: frozenset[int] = frozenset(), detectors: Sequence[Detector] | None = None,
                 dns_events: DnsEventSource | None = None, with_history: bool | None = None, with_tls: bool | None = None) -> None:
        """dns_events: DnsStats と共有する DnsEventSource(同じパケットの DNS を 1 回だけ解析する)。省略すると自分用を作る。
        with_history: 「初めて」の記録を持つか。省略すると、設定で有効なら持つ(ただし、検知器を直接渡すとき = 試験では持たない。True で持てる)。
        with_tls: TLS の ClientHello を読むか。with_history と同じ決め方(設定で有効なら読む。検知器を直接渡すときは、True にしたときだけ)。"""
        self.cfg = cfg or DetectConfig()
        self._sinks = list(on_alert)
        self._allow = parse_set(self.cfg.allowlist)
        home = HomeNets(self.cfg.home_nets or PRIVATE_NETWORKS)
        # 内部ホストごとの集計は、使う検知器があるときだけ持つ(検知器を直接渡すとき = 試験では、いつも持つ)
        self.features = (FeatureAggregator(home, self.cfg.aggregate, loopback_ifindexes=loopback_ifindexes)
                         if detectors is not None or _needs_features(self.cfg) else None)
        # 「初めて」の記録と基準線(Step 18)。フローと DNS の問い合わせだけから作る(パケットごとの負荷は増えない)
        use_history = self.cfg.history.enabled and (with_history if with_history is not None else detectors is None)
        self.history = HostHistory(self.cfg.history, self.cfg.baseline, home, self.cfg.tls) if use_history else None
        self._hist_feed = _HistoryFeed()
        use_tls = self.cfg.tls.enabled and (with_tls if with_tls is not None else detectors is None)
        self._tls_src = TlsEventSource(loopback_ifindexes) if use_tls else None  # ClientHello は、ここで 1 回だけ読む(Step 19)
        self._tls_feed = _TlsFeed()
        self.ctx = DetectContext(home=home, loopback_ifindexes=loopback_ifindexes, features=self.features, history=self.history)
        self._home = home
        self._foreign_v6_warned = False
        self._now = 0  # 最後に見たフロー・パケットの時刻(学習の残りの計算用)
        self._feat_sec = -1  # 最後に集計を調べた(パケット時刻の)秒
        self._last_ts = 0  # 最後に見たパケットの時刻
        self._lock = threading.Lock()  # recent / 統計(読む側が別スレッドのため)
        self._recent: deque[Alert] = deque(maxlen=self.cfg.recent_max)
        self._last: OrderedDict[tuple[str, str, str, str, str], tuple[int, Severity, int]] = OrderedDict()  # key → (ts, 重大度, 抑制数)
        self._cooldown: dict[str, float] = {}
        self._key_dst: dict[str, bool] = {}
        self._alerts = 0
        self._by_detector: dict[str, int] = {}
        self._sup_cool = self._sup_allow = self._sup_fp = self._errors = self._sink_errors = 0
        self._rules: dict[str, tuple[Suppression, ...]] = {}  # 誤検知の規則(Step 22)を検知器ごとに。丸ごと差し替える(読む側は、いつも一貫した 1 組を見る)
        self._n_rules = 0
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
        self._tls = [d for d in self._dets if d.wants_tls]
        self._feat = [d for d in self._dets if d.wants_features]
        if self.features is not None and self._feat:
            self.features.before_advance = self._check_features
        self._hist = [d for d in self._dets if d.wants_history]
        self._flow = [d for d in self._dets if d.wants_flows]
        self._closed = False

    # ------------------------------------------------------------ 検知器 → 配信
    def _emit(self, alert: Alert) -> None:
        if self._allow.count and (_packed(alert.src) in self._allow or _packed(alert.dst) in self._allow):
            with self._lock:
                self._sup_allow += 1
            return
        for rule in self._rules.get(alert.detector, ()):  # 誤検知の規則: 出さずに数だけ数える(冷却の記録も進めない。規則が切れたら、また普通に出る)
            if alert.ts_ns < rule.expires_ns and rule.matches(alert):
                with self._lock:
                    self._sup_fp += 1
                return
        cooldown_ns = int(self._cooldown.get(alert.detector, 300.0) * _NS)
        key = alert.key if self._key_dst.get(alert.detector, True) else (alert.detector, alert.kind, alert.src, "", alert.subject)
        with self._lock:
            prev = self._last.get(key)
            if prev is not None and abs(alert.ts_ns - prev[0]) < cooldown_ns and alert.severity <= prev[1]:
                self._last[key] = (prev[0], prev[1], min(prev[2] + 1, _SUPPRESSED_MAX))
                self._sup_cool += 1
                return
            alert = self._enrich(alert)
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

    def set_suppressions(self, rules: Sequence[Suppression]) -> None:
        """誤検知として人が記録した規則(いま有効なもの)に、丸ごと差し替える(別スレッドから呼んでよい)。
        規則に当てはまるアラートは出さない。**出さない方向にしか働かない**(これで遮断が増えることはない)。上限は MAX_SUPPRESSIONS 件。"""
        kept = tuple(rules)[:MAX_SUPPRESSIONS]
        by_det: dict[str, list[Suppression]] = {}
        for r in kept:
            by_det.setdefault(r.detector, []).append(r)
        self._rules = {d: tuple(v) for d, v in by_det.items()}  # 先に dict を作ってから差し替える(途中の形を見せない)
        self._n_rules = len(kept)

    def _enrich(self, alert: Alert) -> Alert:
        """内部ホスト → 外部の相手のアラートに、「初めての相手か」を足す(判断できたときだけ)。学習を終えたホストにとって初めての相手なら、
        確信度を 1 段上げる(`novelty_boost`)。**アラートを新しく作ることはしない**(初めての相手は日常的に多いので、単独では通知しない)。"""
        h = self.history
        if h is None or alert.detector == "baseline" or not alert.src or not alert.dst:
            return alert
        try:
            src, dst = _packed(alert.src), _packed(alert.dst)
            if not src or not dst or src not in self._home or dst in self._home or is_special_addr(dst):
                return alert
            novelty = h.peer_novelty(alert.src, alert.dst, alert.ts_ns)
            if novelty not in ("new_peer", "known_peer"):
                return alert
            conf = alert.confidence
            if novelty == "new_peer" and self.cfg.history.novelty_boost and conf < Confidence.HIGH:
                conf = Confidence(int(conf) + 1)
            return replace(alert, confidence=conf, details={**alert.details, "novelty": novelty})
        except Exception:  # noqa: BLE001 - 根拠の付け足しの失敗で、アラートを失わない
            log.debug("novelty の付け足しに失敗しました", exc_info=True)
            return alert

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
        if self.features is not None and summaries:
            self.features.add(summaries)
            self._last_ts = summaries[-1].ts_ns
            self._now = max(self._now, self._last_ts)
            sec = summaries[-1].ts_ns // _NS
            if self._feat_sec < 0:
                self._feat_sec = sec  # 間隔は、最初のパケットから数える
            elif sec >= self._feat_sec + self.cfg.aggregate.eval_interval_s:
                self._feat_sec = sec
                self._check_features(summaries[-1].ts_ns)
        for d in self._pkt:
            self._guard(d, d.on_packets, frames, summaries)
        if self._evt or self.history is not None:  # DNS は、ここで 1 回だけ読む(DnsStats と共有していれば、すでに読んだ結果を使う)
            events = self._dns_events.events(frames, summaries)
            if events:
                self.on_events(events)
        if self._tls_src is not None:
            self._guard(self._tls_feed, self._feed_tls, frames, summaries)  # type: ignore[arg-type]

    def _feed_tls(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        assert self._tls_src is not None
        events = self._tls_src.events(frames, summaries)
        if events:
            for d in self._tls:
                self._guard(d, d.on_tls, events)
            if self.history is not None:  # 検知器のあとに記録する(いまの接続自身で、JA4 が「知っているもの」にならないように)
                self._guard(self._hist_feed, self.history.on_tls, events)  # type: ignore[arg-type]

    def _check_features(self, now_ns: int) -> None:
        """数字が変わったホストの集計を、特徴を使う検知器に調べさせる(eval_interval_s ごと・次の区間へ進む直前・終了時)。"""
        assert self.features is not None
        hosts = self.features.take_dirty()
        if hosts:
            for d in self._feat:
                self._guard(d, d.on_features, self.features, hosts, now_ns)

    def on_events(self, events: Sequence[DnsEvent]) -> None:
        for d in self._evt:
            self._guard(d, d.on_events, events)
        if self.history is not None:  # 検知器のあとに記録する(いまの問い合わせ自身で、名前が「知っているもの」にならないように)
            self._guard(self._hist_feed, self.history.on_dns, events)  # type: ignore[arg-type]

    @property
    def home(self) -> HomeNets:
        """いま「内部」とみなしている範囲(相関・危険度順の API が、同じ範囲を使う)。"""
        return self._home

    def set_local_networks(self, networks: Sequence[str]) -> None:
        """設定の home_nets に足す範囲(この LAN のグローバル IPv6 プレフィックス)を入れ替える。パケットの処理と同じ排他のもとで呼ぶ。"""
        self._home.set_local(tuple(networks))
        if self.features is not None:
            self.features.forget_home_cache()

    def _check_foreign_v6(self, record: FlowRecord) -> None:
        """グローバル IPv6 どうしで、どちらも内部でない通信は、内部の端末を外部と取り違えている印(1 回だけ知らせる)。"""
        c, s, home = record.client_addr, record.server_addr, self._home
        if len(c) != 16 or len(s) != 16 or c[0] & 0xE0 != 0x20 or s[0] & 0xE0 != 0x20 or c in home or s in home:
            return
        self._foreign_v6_warned = True
        log.warning("グローバル IPv6 の通信で、どちら側も内部の範囲にありません(例: %s → %s)。どちらかがこの LAN の端末なら、"
                    "[detect] home_nets にそのプレフィックスを足してください", ip_text(c), ip_text(s))

    def on_flow(self, record: FlowRecord) -> None:
        if not self._foreign_v6_warned and isinstance(record, FlowRecord):  # 壊れた入力の隔離は、下の _guard に任せる
            self._check_foreign_v6(record)
        for d in self._flow:
            self._guard(d, d.on_flow, record)
        if self.history is not None:  # 検知器のあとに入れる(このフロー自身で、相手が「知っている相手」にならないように)
            self._guard(self._hist_feed, self._feed_flow, record)  # type: ignore[arg-type]

    def _feed_flow(self, record: FlowRecord) -> None:
        assert self.history is not None
        self._now = max(self._now, record.end_ns)
        update = self.history.on_flow(record)
        if update is not None:
            for d in self._hist:
                self._guard(d, d.on_history, update)

    def take_history(self, limit: int = 5000) -> tuple[list[SeenRow], list[HostHourRow]]:
        """まだ保存していない履歴(「初めて」の記録・1 時間の要約)を取り出す。保存する側(Service)が、解析と同じ排他のもとで呼ぶ。"""
        return self.history.take_dirty(limit) if self.history is not None else ([], [])

    def take_tls(self, limit: int = 5000) -> list[TlsRow]:
        """まだ保存していない TLS クライアントの記録(JA4・SNI・宛先)を取り出す。take_history と同じ扱い。"""
        return self.history.take_dirty_tls(limit) if self.history is not None else []

    def tls_rows(self, limit: int, host: str | None = None, ja4: str | None = None, sni: str | None = None) -> list[TlsRow]:
        """メモリにある TLS クライアントの記録(新しい順)。保存(DB)が無いときの、API の代わり。呼ぶ側が、解析と同じ排他のもとで呼ぶ。"""
        if self.history is None:
            return []
        rows = [r for r in self.history.tls.rows(host) if (ja4 is None or r.ja4 == ja4) and (sni is None or r.sni == sni)]
        rows.sort(key=lambda r: (-r.last_ns, r.host, r.ja4, r.sni, r.dst))
        return rows[:max(limit, 0)]

    def tick(self, now_ns: int) -> None:
        self._now = max(self._now, now_ns)
        if self.features is not None and self.features.dirty:  # 通信が止まると on_packets が呼ばれないので、残りはここで調べる
            sec = now_ns // _NS
            if sec >= self._feat_sec + self.cfg.aggregate.eval_interval_s:
                self._feat_sec = sec
                self._check_features(self._last_ts)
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
        if self.features is not None and self._last_ts:
            self._check_features(self._last_ts)  # 最後の秒のぶん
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
                suppressed_allowlist=self._sup_allow, suppressed_fp=self._sup_fp, suppression_rules=self._n_rules, errors=self._errors, sink_errors=self._sink_errors,
                disabled=tuple(sorted(self._disabled)), tracked={**{d.name: d.tracked() for d in self._dets}, **({"history": self.history.tracked()} if self.history is not None else {})},
                detectors=tuple(d.name for d in self._dets if d.name not in self._disabled),
                blind={d.name: d.blind for d in self._dets if d.blind}, history=self._history_stats(),
                tls=self._tls_src.counters.to_dict() if self._tls_src is not None else {})

    def _history_stats(self) -> dict[str, int]:
        h = self.history
        if h is None:
            return {}
        out = {"entries": len(h.seen), "evicted": h.seen.evicted, "refused": h.seen.refused, "pending": h.seen.pending(), **h.learning_summary(self._now),
               "tls_entries": len(h.tls), "tls_evicted": h.tls.evicted, "tls_pending": h.tls.pending(), "ja4_kinds": h.tls.ja4_count()}
        if h.baseline is not None:
            out |= {"baseline_hosts": h.baseline.hosts(), "baseline_overflow_hosts": h.baseline.overflow_hosts}
        return out


def _with_details(alert: Alert, **extra: Any) -> Alert:
    return replace(alert, details={**alert.details, **extra})


class _TlsFeed:
    """TLS の抽出が失敗したときに、検知器と同じように隔離して数えるための名前だけの部品(5 回続けて失敗したら、抽出を止める)。"""

    name = "tls"


class _HistoryFeed:
    """履歴への入力が失敗したときに、検知器と同じように隔離して数えるための名前だけの部品(5 回続けて失敗したら、履歴への入力を止める)。"""

    name = "history"


def _packed(text: str) -> bytes:
    try:
        return ipaddress.ip_address(text).packed
    except ValueError:
        return b""
