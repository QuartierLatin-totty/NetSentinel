"""相関(Step 22): 同じホストの検知を、時間でまとめて 1 件(incident)にする。**読み取りだけ**。

入力は Alert の並びだけ(保存したアラート、またはメモリの直近のアラート)。検知器・エンジン・対応(response)には何も書かず、
何も呼ばない。検知器どうしは互いを知らないままで、相関は「出てきたアラートを並べ直すだけ」(新しいアラートを作ることも、
重大度を上げることもしない)。

* ホスト: アラートの src / dst のうち、内部(home_nets)の側。両方が内部なら src、どちらも外部なら src(無ければ dst)。
  外部から内部への探索は、探された内部ホストの incident になり、相手(外部)は peers に出る。
* まとめ方: 同じホストのアラートの間が window_s 秒より空いたら、別の incident。1 件の長さは max_span_s まで。
* 段階: 検知器を、大づかみな「何が起きているか」の種類(STAGE_OF)に分け、最初に現れた順に並べる。
  **攻撃の筋書きを断定するものではない**(順序は、検知した時刻の順にすぎない)。
* メモリ: 入力(max_alerts 件まで)に比例する。1 件の incident が持つアラートは MAX_ALERTS_PER_INCIDENT 件まで(件数は全部数える)。
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

from netsentinel.core.models import Alert, Severity
from netsentinel.detect.config import CorrelateConfig
from netsentinel.detect.netset import PRIVATE_NETWORKS, HomeNets, IpSet, parse_set

MAX_ALERTS_PER_INCIDENT = 200
MAX_PEERS = 8
_NS = 1_000_000_000

# 検知器 → 段階。段階は「大づかみな種類」(探索 → 外部との接触 → 隠れた・定期的な通信 → 持ち出しの疑い → その他)。
STAGE_LABELS = {"scan": "探索", "contact": "外部との接触", "control": "定期的・隠れた通信", "exfil": "持ち出しの疑い", "other": "その他"}
STAGE_OF = {
    "port_scan": "scan", "fanout": "scan", "conn_fail": "scan",
    "bad_ip": "contact", "bad_name": "contact", "ja4": "contact", "dns_server": "contact",
    "beacon": "control", "dns_domain": "control", "long_conn": "control",
    "volume": "exfil",
}  # ここに無い検知器(syn_flood / dns / odd_packets / baseline / これから増えるもの)は "other"


def stage_of(detector: str) -> str:
    return STAGE_OF.get(detector, "other")


@dataclass(frozen=True, slots=True)
class Stage:
    stage: str
    first_ns: int
    count: int
    detectors: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {"stage": self.stage, "label": STAGE_LABELS[self.stage], "first_ns": self.first_ns, "count": self.count, "detectors": list(self.detectors)}


@dataclass(frozen=True, slots=True)
class Incident:
    host: str
    start_ns: int
    end_ns: int
    count: int  # まとめたアラートの数(alerts は、そのうち MAX_ALERTS_PER_INCIDENT 件まで)
    max_severity: Severity
    detectors: tuple[str, ...]
    peers: tuple[str, ...]  # host の相手(多い順。最大 MAX_PEERS)
    stages: tuple[Stage, ...]  # 最初に現れた順
    alerts: tuple[Alert, ...]  # 時刻順

    @property
    def id(self) -> str:
        return f"{self.host}/{self.start_ns}"

    def to_dict(self, *, with_alerts: bool = False) -> dict[str, object]:
        d: dict[str, object] = {"id": self.id, "host": self.host, "start_ns": self.start_ns, "end_ns": self.end_ns, "count": self.count,
                                "max_severity": int(self.max_severity), "detectors": list(self.detectors), "peers": list(self.peers),
                                "stages": [s.to_dict() for s in self.stages]}
        if with_alerts:
            d["alerts"] = [a.to_dict() for a in self.alerts]
            d["alerts_truncated"] = self.count > len(self.alerts)
        return d


def home_set(home_nets: Iterable[str] = ()) -> IpSet:
    """設定の home_nets(空ならプライベートアドレス全般)から、内部の範囲を作る。"""
    nets = tuple(home_nets)
    return parse_set(nets or PRIVATE_NETWORKS)


def _packed(text: str) -> bytes:
    try:
        return ipaddress.ip_address(text).packed
    except ValueError:
        return b""


def host_of(alert: Alert, home: IpSet | HomeNets) -> tuple[str, str]:
    """(ホスト, 相手)。ホストが決められなければ ("", "")。"""
    src, dst = alert.src, alert.dst
    if src and _packed(src) in home:
        return src, dst
    if dst and _packed(dst) in home:
        return dst, src
    if src:
        return src, dst
    return (dst, "") if dst else ("", "")


class _Open:
    __slots__ = ("alerts", "count", "dets", "end", "host", "max_sev", "peers", "stages", "start")

    def __init__(self, host: str, ts: int) -> None:
        self.host, self.start, self.end = host, ts, ts
        self.alerts: list[Alert] = []
        self.count = 0
        self.max_sev = Severity.LOW
        self.dets: dict[str, int] = {}
        self.peers: dict[str, int] = {}
        self.stages: dict[str, list] = {}  # stage → [first_ns, count, {detector}]

    def add(self, a: Alert, peer: str) -> None:
        self.end = max(self.end, a.ts_ns)
        self.count += 1
        if len(self.alerts) < MAX_ALERTS_PER_INCIDENT:
            self.alerts.append(a)
        self.max_sev = max(self.max_sev, a.severity)
        self.dets[a.detector] = self.dets.get(a.detector, 0) + 1
        if peer:
            self.peers[peer] = self.peers.get(peer, 0) + 1
        st = self.stages.setdefault(stage_of(a.detector), [a.ts_ns, 0, set()])
        st[1] += 1
        st[2].add(a.detector)

    def close(self) -> Incident:
        stages = tuple(Stage(k, v[0], v[1], tuple(sorted(v[2]))) for k, v in sorted(self.stages.items(), key=lambda kv: (kv[1][0], kv[0])))
        peers = tuple(p for p, _ in sorted(self.peers.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_PEERS])
        dets = tuple(d for d, _ in sorted(self.dets.items(), key=lambda kv: (-kv[1], kv[0])))
        return Incident(self.host, self.start, self.end, self.count, self.max_sev, dets, peers, stages, tuple(self.alerts))


def correlate(alerts: Iterable[Alert], home: IpSet | HomeNets, cfg: CorrelateConfig | None = None) -> list[Incident]:
    """アラートを incident にまとめる。新しい順(end_ns の降順、同時刻はホストの順)。ホストが決められないアラートは、まとめない。"""
    cfg = cfg or CorrelateConfig()
    window, span = int(cfg.window_s * _NS), int(cfg.max_span_s * _NS)
    ordered = sorted(alerts, key=lambda a: (a.ts_ns, a.detector, a.kind))
    if len(ordered) > cfg.max_alerts:
        ordered = ordered[-cfg.max_alerts:]  # 新しい方を残す
    open_: dict[str, _Open] = {}
    done: list[Incident] = []
    for a in ordered:
        host, peer = host_of(a, home)
        if not host:
            continue
        cur = open_.get(host)
        if cur is not None and (a.ts_ns - cur.end > window or a.ts_ns - cur.start > span):
            done.append(cur.close())
            cur = None
        if cur is None:
            cur = open_[host] = _Open(host, a.ts_ns)
        cur.add(a, peer)
    done.extend(o.close() for o in open_.values())
    done.sort(key=lambda i: (-i.end_ns, i.host))
    return done
