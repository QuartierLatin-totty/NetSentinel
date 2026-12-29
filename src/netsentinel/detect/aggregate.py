"""FeatureAggregator: 内部ホストごとの「いつもの通信」を測る土台(Step 16。検知は Step 17 以降がこの上に載る)。

1 パケットずつ読み、ホスト(内部アドレス)× 10 秒の区間 × 60 区間(10 分)に、次を足し込む:
  通信量(bytes / packets の入り・出)、接続の試行(外向きの SYN)、失敗(受け取った RST)、
  通信した外部の相手(アドレス)の種類、外向きの宛先ポートの種類。
ここは**測るだけ**: アラートも対処も出さない(検知器が `features()` を読んで判断する)。判断を分けておくと、同じ集計を
複数の検知(初めての相手、多すぎる、いつもと違う)が共有できて、集計のコストが検知の数に比例しない。

上限(入力が何であっても、メモリは増えない): ホスト max_hosts、区間ごとの相手・ポートの種類 max_distinct、全体の種類の数 max_set_entries。
超えたら数えるのをやめる(種類の数は「以上」。`HostFeatures.peers_capped`)。数えなかった量は `overflow_*` に残る。
しきい値を持つ検知器は `require_peers()` で必要な数を伝える。相手の種類の区間ごとの上限は、それより小さくしない(1 つの区間に集中しても、
しきい値に届く)。全体の枠 max_set_entries は広げない。足りないときは、検知の窓より古い区間の相手・ポートを先に手放す。
窓の外へ出る前に調べ損ねないように、次の区間へ進む直前に `before_advance` を呼ぶ。
集計は足し算と上限つきの和集合だけなので、`merge()` で別の集計(別プロセスのもの)と合わせられる(並列化の準備)。
壊れたパケットでも例外を出さない(IP でないものは数えない)。スレッド安全ではない(呼び出し側が排他する)。
"""

from __future__ import annotations

import logging
import math
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from netsentinel.core.models import PacketSummary, RawFrame
from netsentinel.core.models.packet import PROTO_TCP, TCP_ACK, TCP_RST, TCP_SYN
from netsentinel.core.models.raw_frame import Direction
from netsentinel.detect.config import AggregateConfig
from netsentinel.detect.netset import HomeNets, IpSet

log = logging.getLogger("netsentinel.detect")

NS = 1_000_000_000
_IN = Direction.IN


class _Slot:
    __slots__ = ("attempts", "bytes_in", "bytes_out", "ext_in", "ext_out", "fails", "packets_in", "packets_out", "peers", "peers_capped", "ports", "ports_capped")

    def __init__(self) -> None:
        self.ext_in = self.ext_out = 0  # 外部(内部でない相手)との通信量だけ
        self.bytes_in = self.bytes_out = self.packets_in = self.packets_out = self.attempts = self.fails = 0
        self.peers: set[bytes] = set()
        self.ports: set[int] = set()
        self.peers_capped = self.ports_capped = False


@dataclass(frozen=True, slots=True)
class HostFeatures:
    """あるホストの、直近 N 区間の合計。`peers` / `ports` は種類の数(`*_capped` なら、上限のために数えなかった分があるので「それ以上」)。"""

    bytes_in: int
    bytes_out: int
    packets_in: int
    packets_out: int
    attempts: int  # 外向きの接続の試行(SYN で ACK なし)
    fails: int  # 受け取った RST
    peers: int
    ports: int
    peers_capped: bool
    ports_capped: bool
    window_s: int  # 実際に合計した時間の幅(区間数 × slot_s)
    ext_bytes_in: int = 0  # 外部の相手との通信量だけ(LAN の中の通信を除く)
    ext_bytes_out: int = 0


class FeatureAggregator:
    def __init__(self, home: IpSet | HomeNets, cfg: AggregateConfig | None = None, *, loopback_ifindexes: frozenset[int] = frozenset()) -> None:
        self.cfg = cfg or AggregateConfig()
        self._home = home
        self._loop = loopback_ifindexes
        self._slot_ns = self.cfg.slot_s * NS
        self._hosts: dict[bytes, dict[int, _Slot]] = {}
        self._tot: dict[bytes, list[int]] = {}  # ホスト → [外部への送信量, 受けた RST, 相手の種類の延べ数](窓全体の合計。どの短い窓の値も、これ以下)
        self._home_cache: dict[bytes, bool] = {}  # アドレス → 内部か(IpSet の検索を、同じアドレスで繰り返さない。上限つき)
        self._head = -1  # 見た中で一番新しい区間の番号
        self._entries = 0  # 相手・ポートの種類の延べ数(全体の上限用)
        self.overflow_hosts = 0  # ホストの上限のために数えなかったパケット
        self.overflow_entries = 0  # 種類の上限のために数えなかった相手・ポート
        self.overflow_budget = 0  # そのうち、全体の枠(max_set_entries)が足りなかったもの(検知の見落としにつながる)
        self.stale = 0  # 古すぎて(窓の外で)捨てたパケット
        self.dirty: set[bytes] = set()  # 前回 take_dirty() してから、数字が変わったホスト(検知が、動いたホストだけを調べるため)
        self.before_advance: Callable[[int], None] | None = None  # 次の区間へ進む直前に呼ぶ(引数は、数えた中で一番新しいパケットの時刻)
        self._seen_ns = 0
        self._peer_cap = self.cfg.max_distinct  # 区間ごとの、相手の種類の上限
        self._keep = 0  # 枠が足りないときも手放さない、直近の区間の数(0 = 手放さない)
        self._reclaimed = -1  # 最後に手放す区間を探したときの、区間の番号

    def require_peers(self, threshold: int, window_s: float, *, want: int = 0) -> None:
        """「window_s 秒ほどに、違う相手が threshold 台以上」を調べる検知器が、集計に必要な分を伝える(何度呼んでも、大きいほうに合わせる)。

        区間ごとの上限は threshold 未満にしない。want(重大度の判定などで、数えられるとよい数)は、1 区間で全体の枠の 1/8 までなら数える。
        """
        self._peer_cap = max(self._peer_cap, threshold, min(want, self.cfg.max_set_entries // 8))
        self._keep = max(self._keep, min(self.cfg.slots, max(1, math.ceil(window_s / self.cfg.slot_s))))

    # ------------------------------------------------------------------ 入力
    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        self.add(summaries)

    def add(self, summaries: Iterable[PacketSummary]) -> None:
        cache, loop, count = self._home_cache, self._loop, self._count
        for s in summaries:
            src = s.src
            if not s.ip_version or not src:
                continue
            if loop and s.direction == _IN and s.ifindex in loop:
                continue
            dst = s.dst
            src_home = cache.get(src)
            if src_home is None:
                src_home = self._classify(src)
            dst_home = cache.get(dst)
            if dst_home is None:
                dst_home = self._classify(dst)
            if src_home:
                count(src, s, True, None if dst_home else dst, not dst_home)
            if dst_home:
                count(dst, s, False, None, not src_home)

    def _classify(self, addr: bytes) -> bool:
        if len(self._home_cache) >= 65_536:  # 送信元を偽って増やされても、表は増えない
            self._home_cache.clear()
        r = self._home_cache[addr] = addr in self._home
        return r

    def forget_home_cache(self) -> None:
        """内部の範囲が変わったので、覚えた「内部かどうか」を捨てる。"""
        self._home_cache.clear()

    def take_dirty(self) -> set[bytes]:
        """前回からの間に数字が変わったホストを返し、空にする。"""
        d, self.dirty = self.dirty, set()
        return d

    def _count(self, host: bytes, s: PacketSummary, out: bool, peer: bytes | None, external: bool) -> None:
        idx = s.ts_ns // self._slot_ns
        if idx > self._head:
            if self.before_advance is not None and self.dirty:
                self.before_advance(self._seen_ns)  # まだ調べていない分が、窓の外へ出る前に
            self._advance(idx)
        elif idx <= self._head - self.cfg.slots:
            self.stale += 1
            return
        slots = self._hosts.get(host)
        if slots is None:
            if len(self._hosts) >= self.cfg.max_hosts:
                self.overflow_hosts += 1
                return
            slots = self._hosts[host] = {}
            self._tot[host] = [0, 0, 0]
        slot = slots.get(idx)
        if slot is None:
            slot = slots[idx] = _Slot()
        self.dirty.add(host)
        if s.ts_ns > self._seen_ns:  # noqa: PLR1730 - 1 パケットごとに通るので、max() は呼ばない
            self._seen_ns = s.ts_ns
        tot = self._tot[host]
        if out:
            slot.bytes_out += s.wire_len
            if external:
                slot.ext_out += s.wire_len
                tot[0] += s.wire_len
            slot.packets_out += 1
            if s.proto == PROTO_TCP:
                if s.tcp_flags & (TCP_SYN | TCP_ACK) == TCP_SYN:
                    slot.attempts += 1
            if peer is not None:
                if peer not in slot.peers:
                    if len(slot.peers) < self._peer_cap and self._has_room():
                        slot.peers.add(peer)
                        self._entries += 1
                        tot[2] += 1
                    else:
                        slot.peers_capped = True
                        self.overflow_entries += 1
            if s.dport and s.dport not in slot.ports:
                if len(slot.ports) < self.cfg.max_distinct and self._has_room():
                    slot.ports.add(s.dport)
                    self._entries += 1
                else:
                    slot.ports_capped = True
                    self.overflow_entries += 1
        else:
            slot.bytes_in += s.wire_len
            if external:
                slot.ext_in += s.wire_len
            slot.packets_in += 1
            if s.proto == PROTO_TCP and s.tcp_flags & TCP_RST:
                slot.fails += 1
                tot[1] += 1

    def _has_room(self) -> bool:
        """全体の枠に、あと 1 つ入るか。足りなければ、検知の窓より古い区間の相手・ポートを手放してみる(区間が進むごとに 1 回だけ)。"""
        if self._entries < self.cfg.max_set_entries:
            return True
        if self._keep and self._reclaimed != self._head:
            self._reclaimed = self._head
            self._reclaim(self._head - self._keep + 1)
            if self._entries < self.cfg.max_set_entries:
                return True
        self.overflow_budget += 1
        if self.overflow_budget == 1:
            log.warning("集計の枠(max_set_entries=%d)がいっぱいで、新しい相手・ポートを数えられません。大量接続などを見落とす可能性があります。"
                        "通信量を確認するか、[detect.aggregate] max_set_entries を増やしてください(この警告は 1 回だけです)", self.cfg.max_set_entries)
        return False

    def _reclaim(self, oldest_kept: int) -> None:
        """oldest_kept より古い区間の、相手・ポートの中身を手放す(通信量などの数字は残す。手放した区間は「以上」になる)。"""
        for host, slots in self._hosts.items():
            for i, sl in slots.items():
                if i >= oldest_kept:
                    continue
                if sl.peers:
                    self._entries -= len(sl.peers)
                    self._tot[host][2] -= len(sl.peers)
                    sl.peers = set()
                    sl.peers_capped = True
                if sl.ports:
                    self._entries -= len(sl.ports)
                    sl.ports = set()
                    sl.ports_capped = True

    def _advance(self, idx: int) -> None:
        """新しい区間に進んだ: 窓の外に出た区間を捨て、空になったホストも捨てる(ホストの数の上限を、使われていない分が塞がない)。"""
        self._head = idx
        oldest = idx - self.cfg.slots + 1
        for host in list(self._hosts):
            slots = self._hosts[host]
            for i in [i for i in slots if i < oldest]:
                dead = slots.pop(i)
                self._entries -= len(dead.peers) + len(dead.ports)
                tot = self._tot[host]
                tot[0] -= dead.ext_out
                tot[1] -= dead.fails
                tot[2] -= len(dead.peers)
            if not slots:
                del self._hosts[host]
                del self._tot[host]

    # ------------------------------------------------------------------ 出力
    def hosts(self) -> list[bytes]:
        return list(self._hosts)

    def upper_bounds(self, host: bytes) -> tuple[int, int, int] | None:
        """(外部への送信量, 受けた RST, 相手の種類の延べ数)を、窓全体で。どの短い窓の値も、これ以下(検知が、調べる必要の無いホストを O(1) で除くため)。見ていなければ None。"""
        t = self._tot.get(host)
        return None if t is None else (t[0], t[1], t[2])

    def features(self, host: bytes, *, last_slots: int | None = None, distinct: bool = True) -> HostFeatures | None:
        """host の、直近 last_slots 区間(省略 = 全部)の合計。そのホストを見ていなければ None。最新の区間は、まだ途中でもよい。

        distinct=False: 相手・ポートの種類の数を、重複を除かずに区間ごとの数の合計(= 本当の数の**上限**)で返す(速い。しきい値に届くかの前判定用)。
        """
        slots = self._hosts.get(host)
        if not slots:
            return None
        n = min(last_slots or self.cfg.slots, self.cfg.slots)
        lo = self._head - n + 1
        tot = [0, 0, 0, 0, 0, 0, 0, 0]
        peers: set[bytes] = set()
        ports: set[int] = set()
        npeers = nports = 0
        pc = qc = False
        for i, sl in slots.items():
            if i < lo:
                continue
            tot[0] += sl.bytes_in
            tot[1] += sl.bytes_out
            tot[2] += sl.packets_in
            tot[3] += sl.packets_out
            tot[4] += sl.attempts
            tot[5] += sl.fails
            tot[6] += sl.ext_in
            tot[7] += sl.ext_out
            if distinct:
                peers |= sl.peers
                ports |= sl.ports
            else:
                npeers += len(sl.peers)
                nports += len(sl.ports)
            pc |= sl.peers_capped
            qc |= sl.ports_capped
        if distinct:
            npeers, nports = len(peers), len(ports)
        return HostFeatures(tot[0], tot[1], tot[2], tot[3], tot[4], tot[5], npeers, nports, pc, qc, n * self.cfg.slot_s, tot[6], tot[7])

    def entries(self) -> int:
        return self._entries

    # ------------------------------------------------------------------ 合成(別の集計を足す)
    def merge(self, other: FeatureAggregator) -> None:
        """other の中身を、この集計に足す(足し算と、上限つきの和集合)。同じ設定(区間の幅・数)で作った集計どうしだけ。other は変わらない。"""
        if (other.cfg.slot_s, other.cfg.slots) != (self.cfg.slot_s, self.cfg.slots):
            raise ValueError("区間の幅と数が違う集計は、合わせられません")
        if other._head > self._head:  # noqa: SLF001
            self._advance(other._head)  # noqa: SLF001
        for host, oslots in other._hosts.items():  # noqa: SLF001
            for i, o in oslots.items():
                if i <= self._head - self.cfg.slots:
                    self.stale += 1
                    continue
                slots = self._hosts.get(host)
                if slots is None:
                    if len(self._hosts) >= self.cfg.max_hosts:
                        self.overflow_hosts += 1
                        continue
                    slots = self._hosts[host] = {}
                    self._tot[host] = [0, 0, 0]
                sl = slots.get(i)
                if sl is None:
                    sl = slots[i] = _Slot()
                sl.bytes_in += o.bytes_in
                sl.bytes_out += o.bytes_out
                sl.ext_in += o.ext_in
                sl.ext_out += o.ext_out
                sl.packets_in += o.packets_in
                sl.packets_out += o.packets_out
                sl.attempts += o.attempts
                self.dirty.add(host)
                sl.fails += o.fails
                sl.peers_capped |= o.peers_capped
                sl.ports_capped |= o.ports_capped
                for peer in o.peers:
                    self._merge_one(sl.peers, peer, sl, "peers_capped", self._peer_cap)
                for port in o.ports:
                    self._merge_one(sl.ports, port, sl, "ports_capped", self.cfg.max_distinct)
        for host in list(other._hosts):  # noqa: SLF001
            if host in self._hosts:
                self._retotal(host)

    def _retotal(self, host: bytes) -> None:
        sl = self._hosts[host].values()
        self._tot[host] = [sum(x.ext_out for x in sl), sum(x.fails for x in sl), sum(len(x.peers) for x in sl)]

    def _merge_one(self, into: set, item: object, sl: _Slot, flag: str, cap: int) -> None:
        if item in into:
            return
        if len(into) < cap and self._entries < self.cfg.max_set_entries:
            into.add(item)
            self._entries += 1
        else:
            setattr(sl, flag, True)
            self.overflow_entries += 1
