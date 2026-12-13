"""TrafficStats: パケットを時間バケット(1 秒 → 1 分)と上位ホストに集計する PacketConsumer。

    AnalysisSink ─▶ TrafficStats ─▶ snapshot()(UI・API・DB が定期的に読む)

設計(それぞれテストあり):
  * 時間はパケットの時刻(pcap の再生でも同じ結果)。実時間で動かすときは、パケットが来ない間も `tick(now_ns)` を呼ぶ。
  * ホットパスが更新するのは「いまの 1 秒バケット」だけ。1 分バケットは、1 秒バケットが保持期間(keep_seconds)を過ぎて
    捨てられるときに足し込む(ロールアップ)。表示のときは「1 分バケット + まだ残っている 1 秒バケット」を分ごとに合わせるので、
    どの時点でも合計は正確。
  * 保存則: totals.packets + late_dropped + ignored_loopback_dup == packets_seen。
    totals は「捨てられたバケットの合計 + 1 分バケット + 1 秒バケット」から求める(別に数えない = 食い違いようがない)。
  * メモリは頭打ち: 1 秒バケット ≤ keep_seconds 個、1 分バケット ≤ keep_minutes 個、上位集計は BoundedCounter。
    保持期間より古い時刻のパケット(時計が大きく戻った)は、`late_dropped` に数える。
  * 向き別・プロトコル別の bytes は wire_len(Ethernet ヘッダを含む線上の長さ)。snaplen には影響されない。
スレッド安全ではない(呼び出し側が排他する)。
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from netsentinel.core.models import (
    Counters,
    DnsSnapshot,
    RawFrame,
    StatsSnapshot,
    TopEntry,
    TrafficPoint,
)
from netsentinel.core.models.packet import (
    F_FRAGMENT,
    F_MALFORMED,
    F_TRUNCATED,
    PROTO_ICMP,
    PROTO_ICMPV6,
    PROTO_TCP,
    PROTO_UDP,
    PacketSummary,
)
from netsentinel.core.models.raw_frame import Direction
from netsentinel.core.models.stats import N_COUNTERS
from netsentinel.stats.config import StatsConfig
from netsentinel.stats.topn import WindowedTop

_NS = 1_000_000_000
_ANOMALY = F_TRUNCATED | F_MALFORMED | F_FRAGMENT
_IN = Direction.IN

# Counters のフィールド位置(Counters の定義順。test で _fields と突き合わせる)
_PKT, _BYT = 0, 3  # + 向き(0=IN 1=OUT 2=OTHER)
_TCP_P, _UDP_P, _ICMP_P, _OTHER_P, _NONIP_P = 6, 7, 8, 9, 10
_BYTE_OFFSET = 5  # プロトコル別のバイト数は、パケット数の位置 + 5
_ANOM = 16
_PROTO_SLOT = {PROTO_TCP: _TCP_P, PROTO_UDP: _UDP_P, PROTO_ICMP: _ICMP_P, PROTO_ICMPV6: _ICMP_P}


def _addr_text(packed: bytes) -> str:
    return str(ipaddress.ip_address(packed)) if len(packed) in (4, 16) else packed.hex()


class TrafficStats:
    # AnalysisSink が consumer をこの名前で呼ぶ(ログ・健全性の表示用)
    consumer_name = "TrafficStats"

    def __init__(self, config: StatsConfig | None = None) -> None:
        self._cfg = config or StatsConfig()
        c = self._cfg
        self._keep_s = c.keep_seconds
        self._keep_m = c.keep_minutes
        self._loopback = c.loopback_ifindexes
        self._secs: dict[int, list[int]] = {}  # 秒(エポック) → カウンタ
        self._mins: dict[int, list[int]] = {}  # 分(エポック) → カウンタ(1 秒バケットから落ちたもの + 遅れて来たもの)
        self._expired = [0] * N_COUNTERS  # 1 分バケットの保持期間も過ぎて捨てたものの合計(totals のため)
        self._newest = -1  # 見た中で最も新しい秒
        self._seen = self._late = self._dup = 0
        self._src = WindowedTop[bytes](c.top_capacity, c.top_bucket_s, c.top_buckets)
        self._dst = WindowedTop[bytes](c.top_capacity, c.top_bucket_s, c.top_buckets)
        self._now_ns = 0

    # ------------------------------------------------------------ PacketConsumer
    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        secs = self._secs
        loop = self._loopback
        src_add, dst_add = self._src.add, self._dst.add
        cur_sec = -1
        cur: list[int] | None = None
        seen = dup = 0
        for s in summaries:
            seen += 1
            d = s.direction
            if d == _IN and s.ifindex in loop:
                dup += 1
                continue
            ts = s.ts_ns
            sec = ts // _NS
            if sec != cur_sec:
                cur = secs.get(sec) if sec <= self._newest else None
                if cur is None:
                    cur = self._bucket_for(sec)
                cur_sec = sec
            if ts > self._now_ns:
                self._now_ns = ts
            if cur is None:  # 保持期間より古すぎて、1 秒バケットには入れられない
                self._add_old(sec, s)
                continue
            wl = s.wire_len
            cur[d] += 1  # _PKT = 0
            cur[_BYT + d] += wl
            if s.ip_version:
                slot = _PROTO_SLOT.get(s.proto, _OTHER_P)
                src_add(ts, s.src, wl)
                dst_add(ts, s.dst, wl)
            else:
                slot = _NONIP_P
            cur[slot] += 1
            cur[slot + _BYTE_OFFSET] += wl
            if s.flags & _ANOMALY:
                cur[_ANOM] += 1
        self._seen += seen
        self._dup += dup

    def close(self) -> None:
        pass

    # ------------------------------------------------------------ バケット管理
    def _bucket_for(self, sec: int) -> list[int] | None:
        """sec の 1 秒バケットを返す(無ければ作る)。保持期間より古ければ None。"""
        if sec > self._newest:
            self._newest = sec
            self._roll()
        elif sec <= self._newest - self._keep_s:
            return None
        bucket = self._secs.get(sec)
        if bucket is None:
            bucket = self._secs[sec] = [0] * N_COUNTERS
        return bucket

    def _roll(self) -> None:
        """いちばん新しい秒が進んだ: 保持期間を過ぎた 1 秒バケットを 1 分バケットに足し込み、古い 1 分バケットを捨てる。"""
        cutoff = self._newest - self._keep_s  # これ以下の秒は、1 秒バケットでは持たない
        stale = [k for k in self._secs if k <= cutoff]
        for k in stale:
            self._merge(self._mins, k // 60, self._secs.pop(k))
        oldest_min = self._newest // 60 - self._keep_m + 1
        for k in [k for k in self._mins if k < oldest_min]:
            gone = self._mins.pop(k)
            for i, v in enumerate(gone):
                self._expired[i] += v

    @staticmethod
    def _merge(target: dict[int, list[int]], key: int, values: list[int]) -> None:
        bucket = target.get(key)
        if bucket is None:
            target[key] = values
        else:
            for i, v in enumerate(values):
                bucket[i] += v

    def _add_old(self, sec: int, s: PacketSummary) -> None:
        """1 秒バケットの保持期間より古いパケット。1 分バケットが残っていればそこへ、無ければ late として捨てる。"""
        minute = sec // 60
        if minute < self._newest // 60 - self._keep_m + 1:
            self._late += 1
            return
        bucket = self._mins.get(minute)
        if bucket is None:
            bucket = self._mins[minute] = [0] * N_COUNTERS
        d, wl = s.direction, s.wire_len
        bucket[d] += 1
        bucket[_BYT + d] += wl
        slot = _PROTO_SLOT.get(s.proto, _OTHER_P) if s.ip_version else _NONIP_P
        bucket[slot] += 1
        bucket[slot + _BYTE_OFFSET] += wl
        if s.flags & _ANOMALY:
            bucket[_ANOM] += 1

    # ------------------------------------------------------------ 時間
    def tick(self, now_ns: int) -> None:
        """パケットが来ない間も時間を進める(実時間で動かすとき、1 秒ごとなどに呼ぶ。巻き戻しはしない)。"""
        if now_ns > self._now_ns:
            self._now_ns = now_ns
        sec = now_ns // _NS
        if sec > self._newest:
            self._newest = sec
            self._roll()
        self._src.advance(now_ns)
        self._dst.advance(now_ns)

    # ------------------------------------------------------------ 参照
    def _minute_view(self) -> dict[int, list[int]]:
        """分ごとの合計(1 分バケット + 残っている 1 秒バケット)。元のデータは変えない。"""
        view = {k: v[:] for k, v in self._mins.items()}
        for sec, values in self._secs.items():
            self._merge(view, sec // 60, values[:])
        return view

    def minute_counters(self, first_min: int | None = None, last_min: int | None = None) -> list[tuple[int, Counters]]:
        """分ごとの合計 [(分の開始 UNIX 秒, Counters), …](古い順)。分の番号が first_min 以上 last_min 未満のものだけ(None は制限なし)。

        いまの途中の分も含む(呼び出し側が「終わった分だけ」を選ぶ)。保存(DB)用で、全体の snapshot より軽い。
        """
        view = self._minute_view()
        return [(m * 60, Counters(*v)) for m, v in sorted(view.items())
                if (first_min is None or m >= first_min) and (last_min is None or m < last_min)]

    def totals(self) -> Counters:
        acc = self._expired[:]
        for group in (self._mins, self._secs):
            for values in group.values():
                for i, v in enumerate(values):
                    acc[i] += v
        return Counters(*acc)

    def snapshot(self, *, seconds: int = 60, minutes: int = 60, top_n: int = 10, dns: DnsSnapshot | None = None) -> StatsSnapshot:
        """いまの統計。seconds / minutes は「終わった」バケットの直近の本数(いまの途中のバケットは含めない)。"""
        now = self._now_ns  # パケット・tick のどちらも _now_ns を進めるので、これが最新
        now_sec = now // _NS
        sec_points = []
        for sec in range(now_sec - seconds, now_sec):
            if sec < 0:
                continue
            values = self._secs.get(sec)
            sec_points.append(TrafficPoint(sec * _NS, 1, Counters(*values) if values else Counters()))
        min_points = []
        if minutes > 0:
            view = self._minute_view()
            now_min = now_sec // 60
            for m in range(now_min - minutes, now_min):
                if m < 0:
                    continue
                values = view.get(m)
                min_points.append(TrafficPoint(m * 60 * _NS, 60, Counters(*values) if values else Counters()))

        def entries(rows: list[tuple[bytes, int, int]]) -> tuple[TopEntry, ...]:
            return tuple(TopEntry(_addr_text(k), c, e) for k, c, e in rows)

        return StatsSnapshot(
            now_ns=now, packets_seen=self._seen, late_dropped=self._late, ignored_loopback_dup=self._dup,
            totals=self.totals(), seconds=tuple(sec_points), minutes=tuple(min_points),
            top_sources=entries(self._src.top(top_n)), top_destinations=entries(self._dst.top(top_n)),
            top_window_s=self._cfg.top_window_s, dns=dns if dns is not None else DnsSnapshot())
