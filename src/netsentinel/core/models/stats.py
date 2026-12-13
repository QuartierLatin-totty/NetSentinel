"""統計の出力の型(UI・API・DB が使う共通の形)。計算は `netsentinel.stats` が行う。"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, NamedTuple


class Counters(NamedTuple):
    """1 つの時間バケット(または合計)で数える値。向き・プロトコル別のパケット数とバイト数。

    bytes は wire_len(Ethernet ヘッダを含む、実際の線上の長さ)の合計。direction は自分の PC から見た向き。
    """

    packets_in: int = 0
    packets_out: int = 0
    packets_other: int = 0  # ブロードキャスト、他宛て
    bytes_in: int = 0
    bytes_out: int = 0
    bytes_other: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0  # ICMP と ICMPv6
    other_ip_packets: int = 0
    non_ip_packets: int = 0  # ARP など
    tcp_bytes: int = 0
    udp_bytes: int = 0
    icmp_bytes: int = 0
    other_ip_bytes: int = 0
    non_ip_bytes: int = 0
    anomalous_packets: int = 0  # 切れ・不正・フラグメント

    @property
    def packets(self) -> int:
        return self.packets_in + self.packets_out + self.packets_other

    @property
    def bytes(self) -> int:
        return self.bytes_in + self.bytes_out + self.bytes_other

    def plus(self, other: Counters) -> Counters:  # NamedTuple の + は連結になってしまうので、別名にする
        return Counters(*(a + b for a, b in zip(self, other, strict=True)))


ZERO_COUNTERS = Counters()
N_COUNTERS = len(Counters._fields)


@dataclass(frozen=True, slots=True)
class TrafficPoint:
    """時系列の 1 点(1 バケット)。"""

    start_ns: int
    width_s: int
    counters: Counters

    @property
    def pps(self) -> float:
        return self.counters.packets / self.width_s

    @property
    def bps(self) -> float:
        """ビット毎秒(wire_len ベース)。"""
        return self.counters.bytes * 8 / self.width_s


@dataclass(frozen=True, slots=True)
class TopEntry:
    """上位の 1 件。count は『真の値の上限』、error は『最大でどれだけ多く見積もっているか』(真の値は count - error 以上)。

    相手の少ない通常の状況では error は 0(正確)。種類が上限を超えて増えたとき(攻撃など)だけ、error が現れる。
    """

    key: str
    count: int
    error: int = 0

    @property
    def lower_bound(self) -> int:
        return self.count - self.error


@dataclass(frozen=True, slots=True)
class DnsSnapshot:
    queries: int = 0
    responses: int = 0
    nxdomain: int = 0
    servfail: int = 0
    undecodable: int = 0  # DNS のポートだが、DNS として読めなかったもの
    recent_queries: int = 0  # 直近の窓(既定 60 秒)
    recent_nxdomain: int = 0
    top_queries: tuple[TopEntry, ...] = ()
    top_nxdomain: tuple[TopEntry, ...] = ()


@dataclass(frozen=True, slots=True)
class StatsSnapshot:
    now_ns: int  # 統計の時計(最後のパケット、または tick の時刻)
    packets_seen: int  # 受け取ったパケットすべて = totals.packets + late_dropped + ignored_loopback_dup
    late_dropped: int  # 保持期間(分バケットの分)より古く、数えられなかったパケット
    ignored_loopback_dup: int  # lo の IN 側の複製(二重に数えないため除外)
    totals: Counters  # 起動からの合計
    seconds: tuple[TrafficPoint, ...]  # 古い順。直近の 1 秒バケット
    minutes: tuple[TrafficPoint, ...]  # 古い順。直近の 1 分バケット
    top_sources: tuple[TopEntry, ...]  # 直近の窓で、送信したバイト数が多いホスト
    top_destinations: tuple[TopEntry, ...]  # 同じく、受信したバイト数が多いホスト
    top_window_s: int
    dns: DnsSnapshot = field(default_factory=DnsSnapshot)

    def to_dict(self) -> dict[str, Any]:
        def point(p: TrafficPoint) -> dict[str, Any]:
            return {"start_ns": p.start_ns, "width_s": p.width_s, **_counters(p.counters)}

        def top(entries: tuple[TopEntry, ...]) -> list[dict[str, Any]]:
            return [{"key": e.key, "count": e.count, "error": e.error} for e in entries]

        d = self.dns
        return {
            "now_ns": self.now_ns, "packets_seen": self.packets_seen, "late_dropped": self.late_dropped,
            "ignored_loopback_dup": self.ignored_loopback_dup,
            "totals": _counters(self.totals), "seconds": [point(p) for p in self.seconds],
            "minutes": [point(p) for p in self.minutes], "top_window_s": self.top_window_s,
            "top_sources": top(self.top_sources), "top_destinations": top(self.top_destinations),
            "dns": {"queries": d.queries, "responses": d.responses, "nxdomain": d.nxdomain, "servfail": d.servfail,
                    "undecodable": d.undecodable, "recent_queries": d.recent_queries, "recent_nxdomain": d.recent_nxdomain,
                    "top_queries": top(d.top_queries), "top_nxdomain": top(d.top_nxdomain)},
        }


def _counters(c: Counters) -> dict[str, Any]:
    """JSON 用: 各フィールドに加えて、向きの合計(packets / bytes)も入れる(使う側が足し算しなくて済む)。"""
    return {**c._asdict(), "packets": c.packets, "bytes": c.bytes}


class HealthLevel(IntEnum):
    OK = 0
    WARN = 1
    CRITICAL = 2


@dataclass(frozen=True, slots=True)
class HealthIssue:
    level: HealthLevel
    code: str  # 機械が見る識別子(例: "drops", "internal_errors")
    message: str  # 人が読む説明


@dataclass(frozen=True, slots=True)
class HealthReport:
    level: HealthLevel
    issues: tuple[HealthIssue, ...] = ()
    recent_drops: int = 0  # 直前の判定からの取りこぼし(カーネル + agent + core のキュー)
    recent_frames: int = 0  # 同じ間に受け取ったフレーム
    drop_ratio: float = 0.0  # recent_drops / (recent_drops + recent_frames)
    total_drops: int = 0  # 起動からの取りこぼし

    def to_dict(self) -> dict[str, Any]:
        return {"level": self.level.name, "recent_drops": self.recent_drops, "recent_frames": self.recent_frames,
                "drop_ratio": self.drop_ratio, "total_drops": self.total_drops,
                "issues": [{"level": i.level.name, "code": i.code, "message": i.message} for i in self.issues]}
