"""ホストの危険度順(Step 22): 「どのホストから調べるか」の順番の目安。**確率ではない**。読み取りだけ。

点数 = 検知器ごとに「アラートの (重大度の重み × 確信度の係数 × 古さの減衰) の合計」を出して、検知器ごとの上限(detector_cap)で頭打ちにし、足したもの。

* 減衰: 古いアラートほど軽い(half_life_s ごとに半分)。未来の時刻のアラートは、減衰しない(0 秒として数える)。
* 上限: 1 つの検知器が大量に出しても、そのホストの順位を独り占めしない(複数の種類の検知が重なるほうが、上に来る)。
* 内訳: 点数には、必ず検知器ごとの内訳(件数・上限前の値・上限後の値・種類)を付ける。画面で「なぜこの順か」が読める。
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from netsentinel.core.models import Alert
from netsentinel.detect.config import CorrelateConfig
from netsentinel.detect.correlate import host_of
from netsentinel.detect.netset import HomeNets, IpSet

_NS = 1_000_000_000
SEVERITY_WEIGHT = {1: 1.0, 2: 3.0, 3: 8.0}  # 低 / 中 / 高
CONFIDENCE_FACTOR = {1: 0.5, 2: 1.0, 3: 1.5}  # 低 / 中 / 高


@dataclass(frozen=True, slots=True)
class RiskPart:
    detector: str
    count: int
    raw: float  # 上限の前
    points: float  # 上限の後(点数に足した値)
    kinds: tuple[str, ...]
    capped: bool

    def to_dict(self) -> dict[str, object]:
        return {"detector": self.detector, "count": self.count, "raw": round(self.raw, 2), "points": round(self.points, 2), "kinds": list(self.kinds), "capped": self.capped}


@dataclass(frozen=True, slots=True)
class HostRisk:
    host: str
    score: float
    parts: tuple[RiskPart, ...]  # 点数の大きい順
    count: int
    max_severity: int
    first_ns: int
    last_ns: int

    def to_dict(self) -> dict[str, object]:
        return {"host": self.host, "score": round(self.score, 2), "count": self.count, "max_severity": self.max_severity,
                "first_ns": self.first_ns, "last_ns": self.last_ns, "breakdown": [p.to_dict() for p in self.parts]}


def alert_points(a: Alert, now_ns: int, half_life_s: float) -> float:
    age_s = max(0.0, (now_ns - a.ts_ns) / _NS)
    return SEVERITY_WEIGHT.get(int(a.severity), 1.0) * CONFIDENCE_FACTOR.get(int(a.confidence), 1.0) * 0.5 ** (age_s / half_life_s)


def rank_hosts(alerts: Iterable[Alert], home: IpSet | HomeNets, now_ns: int, cfg: CorrelateConfig | None = None) -> list[HostRisk]:
    """点数の大きい順(同点は、新しい検知があるほう、ホストの順)。"""
    cfg = cfg or CorrelateConfig()
    acc: dict[str, dict[str, list]] = {}  # host → detector → [raw, count, {kind}]
    meta: dict[str, list[int]] = {}  # host → [count, max_sev, first, last]
    for a in alerts:
        host, _ = host_of(a, home)
        if not host:
            continue
        det = acc.setdefault(host, {}).setdefault(a.detector, [0.0, 0, set()])
        det[0] += alert_points(a, now_ns, cfg.half_life_s)
        det[1] += 1
        det[2].add(a.kind)
        m = meta.setdefault(host, [0, 0, a.ts_ns, a.ts_ns])
        m[0] += 1
        m[1] = max(m[1], int(a.severity))
        m[2], m[3] = min(m[2], a.ts_ns), max(m[3], a.ts_ns)
    out = []
    for host, dets in acc.items():
        parts = tuple(sorted((RiskPart(d, v[1], v[0], min(v[0], cfg.detector_cap), tuple(sorted(v[2])), v[0] > cfg.detector_cap) for d, v in dets.items()),
                             key=lambda p: (-p.points, p.detector)))
        m = meta[host]
        out.append(HostRisk(host, sum(p.points for p in parts), parts, m[0], m[1], m[2], m[3]))
    out.sort(key=lambda r: (-round(r.score, 6), -r.last_ns, r.host))
    return out
