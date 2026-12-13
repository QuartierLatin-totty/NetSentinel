"""FlowTable: PacketSummary をフローにまとめ、終わったものを FlowExporter に出力する。

    AnalysisSink ─▶ FlowTable(PacketConsumer) ─▶ FlowExporter(DB / 統計 / 検知 / ファイル …)

設計のポイント(それぞれテストあり):

  * キーは正規化した (IP バージョン, プロトコル, VLAN, 小さい側のアドレス:ポート, 大きい側のアドレス:ポート)。
    どちら向きのパケットも同じフローになる。client / server は「最初に通信を始めた側」で決める
    (TCP は SYN を送った側。SYN/ACK を最初に見たなら、その相手が client。SYN を見ていなければ推定で、midstream=True)。
  * 時間はすべてパケットの時刻(ts_ns)。pcap の再生でも同じ結果になり、壁時計に依存しない。
    実時間で動かすときは、パケットが来ない間も `tick(now_ns)` を呼んで期限切れを進める。
  * 攻撃者が作れるものなので、メモリは必ず頭打ち: 全体の上限(max_flows)に加え、「応答の無いフロー」(偽装 SYN の山、
    UDP flood)には別の小さな上限(max_unanswered)を置く。満杯のとき、追い出されるのは応答の無いフローの古い方が先。
    成立した通信(応答のあるフロー)は、SYN flood でも追い出されない。
  * 保存則: 受け付けたパケット数・バイト数は、(出力済みの記録の合計) + (テーブルに残っているものの合計) に必ず一致する。
"""

from __future__ import annotations

import heapq
import logging
from collections import OrderedDict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from netsentinel.core.interfaces import FlowExporter
from netsentinel.core.models import Direction, EndReason, FlowRecord, PacketSummary, RawFrame, TcpState
from netsentinel.core.models.packet import (
    F_FRAGMENT,
    F_LATER_FRAGMENT,
    F_MALFORMED,
    F_TRUNCATED,
    PROTO_TCP,
    TCP_ACK,
    TCP_FIN,
    TCP_RST,
    TCP_SYN,
)
from netsentinel.flow.config import FlowConfig

log = logging.getLogger(__name__)

_ANOMALY = F_TRUNCATED | F_MALFORMED | F_FRAGMENT
_IN = Direction.IN
_NS = 1_000_000_000

_NONE = TcpState.NONE
_SYN_SENT = TcpState.SYN_SENT
_SYN_RECEIVED = TcpState.SYN_RECEIVED
_ESTABLISHED = TcpState.ESTABLISHED
_FIN_WAIT = TcpState.FIN_WAIT
_CLOSED = TcpState.CLOSED
_RESET = TcpState.RESET


@dataclass(frozen=True, slots=True)
class FlowStats:
    packets: int = 0  # テーブルが受け付けた(フローに数えた)パケット
    ignored_non_ip: int = 0  # ARP など、フローにしないもの
    ignored_loopback_dup: int = 0  # lo の IN 側の複製
    flows_created: int = 0
    flows_active: int = 0
    flows_unanswered: int = 0  # active のうち、応答をまだ見ていないもの
    peak_active: int = 0
    exported: int = 0
    exported_by_reason: dict[str, int] = field(default_factory=dict)
    evicted: int = 0
    restarted: int = 0
    midstream: int = 0  # 開始を見ていないフロー(client / server は推定)
    exporter_errors: dict[str, int] = field(default_factory=dict)
    disabled_exporters: tuple[str, ...] = ()


_TOP_KEYS = {
    "bytes": lambda f: f.by[0] + f.by[1],
    "packets": lambda f: f.pk[0] + f.pk[1],
    "syn": lambda f: f.syn,
}


class _Flow:
    """テーブルの中の、可変のフロー。外には FlowRecord(不変)にして出す。"""

    __slots__ = ("key", "id", "segment", "first_d", "init", "answered", "midstream", "state", "closed", "fin_dirs",
                 "isn", "pk", "by", "pl", "tf", "syn", "fin", "rst", "anom", "first", "last", "seg_start")

    key: tuple
    id: int
    segment: int
    first_d: int  # 最初のパケットの向き(0: 小さい側から、1: 大きい側から)
    init: int  # client の向き
    answered: bool
    midstream: bool
    state: TcpState
    closed: bool  # CLOSED / RESET
    fin_dirs: int  # FIN を見た向きのビット(1 << d)
    isn: list  # 向きごとの、SYN(ACK なし)の seq
    pk: list
    by: list
    pl: list
    tf: list
    syn: int
    fin: int
    rst: int
    anom: int
    first: int
    last: int
    seg_start: int


class _ExporterState:
    def __init__(self, exporter: FlowExporter, name: str) -> None:
        self.exporter, self.name = exporter, name
        self.errors = 0
        self.consecutive = 0
        self.disabled = False


class FlowTable:
    def __init__(self, exporters: Iterable[FlowExporter] = (), config: FlowConfig | None = None, *,
                 max_exporter_errors: int = 5) -> None:
        if max_exporter_errors < 1:
            raise ValueError("max_exporter_errors は 1 以上にしてください")
        self._cfg = config or FlowConfig()
        c = self._cfg
        self._tcp_idle = int(c.tcp_idle_timeout_s * _NS)
        self._other_idle = int(c.other_idle_timeout_s * _NS)
        self._unanswered_to = int(c.unanswered_timeout_s * _NS)
        self._linger = int(c.closed_linger_s * _NS)
        self._active_to = int(c.active_timeout_s * _NS)
        self._sweep_every = int(c.sweep_interval_s * _NS)
        self._min_timeout = min(self._tcp_idle, self._other_idle, self._unanswered_to, self._linger)
        self._max_flows = c.max_flows
        self._max_unanswered = c.max_unanswered
        self._loopback = c.loopback_ifindexes
        self._max_errors = max_exporter_errors

        names: dict[str, int] = {}
        self._exporters: list[_ExporterState] = []
        for exporter in exporters:
            base = type(exporter).__name__
            names[base] = names.get(base, 0) + 1
            self._exporters.append(_ExporterState(exporter, base if names[base] == 1 else f"{base}#{names[base]}"))

        # 2 本の LRU(先頭が最も古い)。応答を見たフローは answered へ移る(戻らない)。
        self._unanswered: OrderedDict[tuple, _Flow] = OrderedDict()
        self._answered: OrderedDict[tuple, _Flow] = OrderedDict()
        self._next_id = 1
        self._now = 0
        self._last_sweep = 0
        self._closed = False
        # 統計
        self._packets = self._non_ip = self._dup = 0
        self._created = self._peak = self._exported = self._evicted = self._restarted = self._midstream = 0
        self._by_reason: dict[EndReason, int] = {}

    # ------------------------------------------------------------ PacketConsumer
    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        process = self.process
        for s in summaries:
            process(s)
        if self._now - self._last_sweep >= self._sweep_every:
            self._sweep()

    def process(self, s: PacketSummary) -> None:
        """1 パケットをフローに反映する(on_packets の中身。単体でも呼べる)。"""
        ipv = s.ip_version
        if not ipv:
            self._non_ip += 1
            return
        if s.direction == _IN and s.ifindex in self._loopback:
            self._dup += 1
            return
        src, dst, sp, dp = s.src, s.dst, s.sport, s.dport
        if src < dst or (src == dst and sp <= dp):
            key = (ipv, s.proto, s.vlan, src, sp, dst, dp)
            d = 0
        else:
            key = (ipv, s.proto, s.vlan, dst, dp, src, sp)
            d = 1
        ts = s.ts_ns
        if ts > self._now:
            self._now = ts
        self._packets += 1

        # TCP ヘッダが読めたパケット(切れていない・後続フラグメントでない)だけが、状態遷移に使える。PacketSummary.has_ports と同じ条件
        tcp = s.proto == PROTO_TCP and s.payload_off != 0 and not s.flags & F_LATER_FRAGMENT
        fl = s.tcp_flags if tcp else 0

        f = self._answered.get(key)
        if f is not None:
            lru = self._answered
        else:
            f = self._unanswered.get(key)
            lru = self._unanswered

        if f is not None:
            if fl & TCP_SYN and not fl & TCP_ACK and not fl & TCP_RST and (f.closed or f.isn[d] != s.tcp_seq):
                # 新しい接続の SYN(終わったフローのポート再利用、または ISN が違う)
                self._remove(f, lru)
                self._export(f, EndReason.RESTART)
                self._restarted += 1
                f = None
            elif ts - f.seg_start >= self._active_to and f.pk[0] + f.pk[1]:
                self._export(f, EndReason.ACTIVE_TIMEOUT)
                f.segment += 1
                f.pk, f.by, f.pl, f.tf = [0, 0], [0, 0], [0, 0], [0, 0]
                f.syn = f.fin = f.rst = f.anom = 0
                f.first = f.last = f.seg_start = ts

        if f is None:
            f = self._create(key, d, s, tcp, fl)
            lru = self._unanswered
        else:
            if ts < f.first:
                f.first = ts
            if ts > f.last:
                f.last = ts
            if not f.answered and d != f.first_d:
                f.answered = True
                del self._unanswered[key]
                self._answered[key] = f
                lru = self._answered
            else:
                lru.move_to_end(key)
            if tcp:
                self._tcp_step(f, d, fl)

        # カウンタ(新規フローも、ここで最初のパケットを数える)
        f.pk[d] += 1
        f.by[d] += s.wire_len
        f.pl[d] += s.payload_len
        if tcp:
            f.tf[d] |= fl
            if fl & TCP_SYN and not fl & TCP_ACK:
                f.syn += 1
            if fl & TCP_FIN:
                f.fin += 1
            if fl & TCP_RST:
                f.rst += 1
        if s.flags & _ANOMALY:
            f.anom += 1

    # ------------------------------------------------------------ 時間
    def tick(self, now_ns: int) -> None:
        """パケットが来ない間も、時刻を進めて期限切れを出力する(実時間で動かすとき、1 秒ごとなどに呼ぶ)。"""
        if now_ns > self._now:
            self._now = now_ns
        self._sweep()

    def _sweep(self) -> None:
        now = self._now
        self._last_sweep = now
        min_t = self._min_timeout
        for lru in (self._unanswered, self._answered):
            expired: list[tuple[_Flow, EndReason]] = []
            for f in lru.values():
                idle = now - f.last
                if idle < min_t:
                    break  # LRU の先頭ほど古い。ここから先は、どの種類のタイムアウトにも達していない
                reason = self._expiry(f, idle)
                if reason is not None:
                    expired.append((f, reason))
            for f, reason in expired:
                self._remove(f, lru)
                self._export(f, reason)

    def _expiry(self, f: _Flow, idle: int) -> EndReason | None:
        if f.closed:
            if idle >= self._linger:
                return EndReason.RESET if f.state is _RESET else EndReason.CLOSED
        elif not f.answered:
            if idle >= self._unanswered_to:
                return EndReason.IDLE_TIMEOUT
        elif idle >= (self._tcp_idle if f.key[1] == PROTO_TCP else self._other_idle):
            return EndReason.IDLE_TIMEOUT
        return None

    # ------------------------------------------------------------ 生成・削除
    def _create(self, key: tuple, d: int, s: PacketSummary, tcp: bool, fl: int) -> _Flow:
        # 空きを作る(応答の無いフローの上限 → 全体の上限の順)
        if len(self._unanswered) >= self._max_unanswered:
            self._evict(self._unanswered)
        if len(self._unanswered) + len(self._answered) >= self._max_flows:
            self._evict(self._answered if self._answered else self._unanswered)

        f = _Flow()
        f.key = key
        f.id = self._next_id
        self._next_id += 1
        f.segment = 0
        f.first_d = f.init = d
        f.answered = False
        f.midstream = False
        f.state = _NONE
        f.closed = False
        f.fin_dirs = 0
        f.isn = [None, None]
        f.pk, f.by, f.pl, f.tf = [0, 0], [0, 0], [0, 0], [0, 0]
        f.syn = f.fin = f.rst = f.anom = 0
        f.first = f.last = f.seg_start = s.ts_ns
        if tcp:
            if fl & TCP_RST:
                f.state, f.closed, f.midstream = _RESET, True, True
            elif fl & TCP_SYN:
                if fl & TCP_ACK:  # SYN/ACK を先に見た: 送り手は server
                    f.init = 1 - d
                    f.state = _SYN_RECEIVED
                else:
                    f.state = _SYN_SENT
                    f.isn[d] = s.tcp_seq
            else:
                f.state, f.midstream = _ESTABLISHED, True
            if f.midstream:
                self._midstream += 1
            if fl & TCP_FIN and not f.closed:
                self._tcp_fin(f, d)
        self._unanswered[key] = f
        self._created += 1
        total = len(self._unanswered) + len(self._answered)
        if total > self._peak:
            self._peak = total
        return f

    def _evict(self, lru: OrderedDict[tuple, _Flow]) -> None:
        _, f = lru.popitem(last=False)
        self._evicted += 1
        self._export(f, EndReason.EVICTED)

    @staticmethod
    def _remove(f: _Flow, lru: OrderedDict[tuple, _Flow]) -> None:
        del lru[f.key]

    # ------------------------------------------------------------ TCP 状態
    def _tcp_step(self, f: _Flow, d: int, fl: int) -> None:
        state = f.state
        if fl & TCP_RST:
            if not f.closed:
                f.state, f.closed = _RESET, True
            return
        if state is _SYN_SENT:
            if d != f.init and fl & TCP_ACK:  # server からの SYN/ACK(SYN/ACK を見逃していても、ACK なら成立とみなす)
                f.state = _SYN_RECEIVED if fl & TCP_SYN else _ESTABLISHED
        elif state is _SYN_RECEIVED:
            if d == f.init and fl & TCP_ACK and not fl & TCP_SYN:
                f.state = _ESTABLISHED
        if fl & TCP_FIN:
            self._tcp_fin(f, d)

    @staticmethod
    def _tcp_fin(f: _Flow, d: int) -> None:
        if f.closed:
            return
        f.fin_dirs |= 1 << d
        if f.fin_dirs == 3:
            f.state, f.closed = _CLOSED, True
        else:
            f.state = _FIN_WAIT

    # ------------------------------------------------------------ 出力
    def _record(self, f: _Flow, reason: EndReason | None) -> FlowRecord:
        key = f.key
        c = f.init
        s = 1 - c
        c_addr, c_port = (key[3], key[4]) if c == 0 else (key[5], key[6])
        s_addr, s_port = (key[5], key[6]) if c == 0 else (key[3], key[4])
        return FlowRecord(
            flow_id=f.id, segment=f.segment, ip_version=key[0], proto=key[1], vlan=key[2],
            client_addr=c_addr, client_port=c_port, server_addr=s_addr, server_port=s_port,
            start_ns=f.first, end_ns=f.last,
            c2s_packets=f.pk[c], c2s_bytes=f.by[c], c2s_payload=f.pl[c],
            s2c_packets=f.pk[s], s2c_bytes=f.by[s], s2c_payload=f.pl[s],
            c2s_tcp_flags=f.tf[c], s2c_tcp_flags=f.tf[s], syn_count=f.syn, fin_count=f.fin, rst_count=f.rst,
            anomalous_packets=f.anom, tcp_state=f.state, midstream=f.midstream, answered=f.answered, end_reason=reason)

    def _export(self, f: _Flow, reason: EndReason) -> None:
        record = self._record(f, reason)
        self._exported += 1
        self._by_reason[reason] = self._by_reason.get(reason, 0) + 1
        for state in self._exporters:
            if state.disabled:
                continue
            try:
                state.exporter.on_flow(record)
            except Exception as exc:  # noqa: BLE001 - exporter の失敗で、フローの追跡と他の exporter を止めない
                state.errors += 1
                state.consecutive += 1
                if state.errors == 1 or state.consecutive == self._max_errors:
                    log.error("exporter %s が失敗しました(%d 回目): %s", state.name, state.errors, exc)
                if state.consecutive >= self._max_errors:
                    state.disabled = True
                    log.error("exporter %s を、連続 %d 回の失敗のため外しました", state.name, state.consecutive)
            else:
                state.consecutive = 0

    # ------------------------------------------------------------ 参照・終了
    def snapshot(self) -> list[FlowRecord]:
        """いま続いているフローの記録(end_reason=None)。古い順に近い。UI や統計が定期的に読む。"""
        return [self._record(f, None) for lru in (self._answered, self._unanswered) for f in lru.values()]

    def top(self, n: int, by: str = "bytes") -> list[FlowRecord]:
        """いま続いているフローのうち、`by` が大きい上位 n 件(end_reason=None)。大きい順、同値は flow_id の小さい順。

        snapshot() は全フローの記録を作る(10 万フローでは重い)ので、1 秒ごとの画面更新にはこちらを使う:
        数えるだけで記録を作るのは上位 n 件だけ。by: "bytes" | "packets" | "syn"。
        """
        if by not in _TOP_KEYS:
            raise ValueError(f"by は {sorted(_TOP_KEYS)} のいずれかにしてください: {by!r}")
        key = _TOP_KEYS[by]  # n <= 0 なら nsmallest が空を返す
        flows = (f for lru in (self._answered, self._unanswered) for f in lru.values())
        best = heapq.nsmallest(n, flows, key=lambda f: (-key(f), f.id))
        return [self._record(f, None) for f in best]

    def __len__(self) -> int:
        return len(self._unanswered) + len(self._answered)

    def stats(self) -> FlowStats:
        return FlowStats(
            packets=self._packets, ignored_non_ip=self._non_ip, ignored_loopback_dup=self._dup,
            flows_created=self._created, flows_active=len(self), flows_unanswered=len(self._unanswered),
            peak_active=self._peak, exported=self._exported,
            exported_by_reason={r.name: n for r, n in sorted(self._by_reason.items())},
            evicted=self._evicted, restarted=self._restarted, midstream=self._midstream,
            exporter_errors={s.name: s.errors for s in self._exporters if s.errors},
            disabled_exporters=tuple(s.name for s in self._exporters if s.disabled))

    def close(self) -> None:
        """残っているフローをすべて出力して(SHUTDOWN)、exporter を閉じる。何度呼んでも安全。"""
        if self._closed:
            return
        self._closed = True
        remaining = sorted((f for lru in (self._answered, self._unanswered) for f in lru.values()), key=lambda f: f.id)
        self._answered.clear()
        self._unanswered.clear()
        for f in remaining:
            self._export(f, EndReason.SHUTDOWN)
        for state in self._exporters:
            try:
                state.exporter.close()
            except Exception as exc:  # noqa: BLE001
                state.errors += 1
                log.error("exporter %s の close に失敗しました: %s", state.name, exc)
