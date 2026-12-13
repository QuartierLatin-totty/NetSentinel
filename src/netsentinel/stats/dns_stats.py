"""DnsStats: DNS(UDP/53)の問い合わせ数・NXDOMAIN・SERVFAIL と、よく引かれる名前の上位。

DNS はトンネリング(データを名前に載せる)や DGA(ランダムなドメインを大量に引く)の入り口になるので、
NXDOMAIN の多さと名前の偏りは、Step 10 の検知の材料になる。ここでは数えて見せるところまで。

  * 名前は小文字にそろえて数える(0x20 ビットによるランダム大文字化で別の名前に割れない)。
  * 名前は攻撃者が決められる。parse_dns が制御文字・'.'・'\\' をエスケープ済みだが、UI に出すときは必ずエスケープすること。
  * 名前の種類は攻撃者が増やせるので、上位集計は上限付き(BoundedCounter)。
  * 対象は UDP の 53 番だけ(ポートは設定可)。TCP 上の DNS は再構築が要るので対象外。フラグメント化された DNS は読めず `undecodable`。
スレッド安全ではない(呼び出し側が排他する)。
"""

from __future__ import annotations

from collections.abc import Sequence

from netsentinel.analysis.dns import parse_dns
from netsentinel.core.errors import DnsError
from netsentinel.core.models import DnsSnapshot, RawFrame, TopEntry
from netsentinel.core.models.packet import F_FRAGMENT, F_LATER_FRAGMENT, PROTO_UDP, PacketSummary
from netsentinel.core.models.raw_frame import Direction
from netsentinel.stats.config import StatsConfig
from netsentinel.stats.topn import WindowedTop

_IN = Direction.IN
_RCODE_SERVFAIL, _RCODE_NXDOMAIN = 2, 3
_MAX_PARSE_BYTES = 1500  # 通常の UDP DNS は 512〜1232 バイト。それ以上は読まない(CPU を食わせない)


class DnsStats:
    consumer_name = "DnsStats"

    def __init__(self, config: StatsConfig | None = None, *, ports: Sequence[int] = (53,)) -> None:
        self._cfg = config or StatsConfig()
        self._ports = frozenset(ports)
        self._loopback = self._cfg.loopback_ifindexes
        c = self._cfg
        self._queries = WindowedTop[str](c.top_capacity, c.top_bucket_s, c.top_buckets)
        self._nx = WindowedTop[str](c.top_capacity, c.top_bucket_s, c.top_buckets)
        self.queries = self.responses = self.nxdomain = self.servfail = self.undecodable = 0
        self._now_ns = 0

    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        ports = self._ports
        loop = self._loopback
        for frame, s in zip(frames, summaries, strict=True):
            if s.proto != PROTO_UDP or not s.payload_off or s.flags & F_LATER_FRAGMENT:
                continue
            if s.sport not in ports and s.dport not in ports:
                continue
            if s.direction == _IN and s.ifindex in loop:
                continue
            if s.ts_ns > self._now_ns:
                self._now_ns = s.ts_ns
            if s.flags & F_FRAGMENT:  # 先頭フラグメントだけでは、DNS として読み切れない
                self.undecodable += 1
                continue
            data = frame.data[s.payload_off:s.payload_off + min(s.payload_len, _MAX_PARSE_BYTES)]
            try:
                msg = parse_dns(data)
            except DnsError:
                self.undecodable += 1
                continue
            qname = msg.questions[0].name.lower() if msg.questions else ""
            if not msg.is_response:
                self.queries += 1
                if qname:
                    self._queries.add(s.ts_ns, qname)
                else:
                    self._queries.add(s.ts_ns, "(質問なし)")
            else:
                self.responses += 1
                if msg.rcode == _RCODE_NXDOMAIN:
                    self.nxdomain += 1
                    self._nx.add(s.ts_ns, qname or "(質問なし)")
                elif msg.rcode == _RCODE_SERVFAIL:
                    self.servfail += 1

    def close(self) -> None:
        pass

    def tick(self, now_ns: int) -> None:
        if now_ns > self._now_ns:
            self._now_ns = now_ns
        self._queries.advance(now_ns)
        self._nx.advance(now_ns)

    def snapshot(self, *, top_n: int = 10) -> DnsSnapshot:
        def entries(top: WindowedTop[str]) -> tuple[TopEntry, ...]:
            return tuple(TopEntry(k, c, e) for k, c, e in top.top(top_n))

        return DnsSnapshot(
            queries=self.queries, responses=self.responses, nxdomain=self.nxdomain, servfail=self.servfail,
            undecodable=self.undecodable, recent_queries=self._queries.total, recent_nxdomain=self._nx.total,
            top_queries=entries(self._queries), top_nxdomain=entries(self._nx))
