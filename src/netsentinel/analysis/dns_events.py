"""DnsEventSource: パケットの束から、DNS(UDP)のパケットだけを選んで 1 回だけ読み解き、DnsEvent にする。

統計(DnsStats)と検知(DNS の検知器)が、同じ `DnsEventSource` を共有すると、同じ束に対する解析は 1 回で済む
(最後の 1 束だけ覚えていて、同じ束(同じ list オブジェクト)が来たら、前の結果を返す)。
共有しなければ、それぞれが自分の分を解析する(結果は同じ)。

選ぶ条件(統計と検知の、これまでの条件の和集合にしてあり、各側が自分の条件でさらに絞る):
  UDP で L4 ペイロードがあり、先頭でないフラグメントでなく、送信元か宛先のポートが `ports` にあり、
  ループバック IF の IN 側の複製(同じパケットを 2 回数えないため)でないもの。
壊れたパケットで例外を出さない(DNS として読めなければ status=DNS_UNDECODABLE)。スレッド安全ではない(呼び出し側が排他する)。
"""

from __future__ import annotations

from collections.abc import Sequence

from netsentinel.analysis.dns import parse_dns
from netsentinel.core.errors import DnsError
from netsentinel.core.models import DNS_FRAGMENT, DNS_UNDECODABLE, DnsEvent, PacketSummary, RawFrame
from netsentinel.core.models.packet import F_FRAGMENT, F_LATER_FRAGMENT, PROTO_UDP
from netsentinel.core.models.raw_frame import Direction

MAX_PARSE_BYTES = 1500  # 通常の UDP DNS は 512〜1232 バイト。それ以上は読まない(CPU を食わせない)
_IN = Direction.IN


class DnsEventSource:
    def __init__(self, ports: Sequence[int] = (53,), loopback_ifindexes: frozenset[int] = frozenset()) -> None:
        self.ports = frozenset(ports)
        self.loopback = frozenset(loopback_ifindexes)
        self._last: tuple[Sequence[RawFrame], Sequence[PacketSummary], tuple[DnsEvent, ...]] | None = None
        self.parsed = 0  # 実際に parse_dns を呼んだ回数(共有できているかの確認用)

    def events(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> tuple[DnsEvent, ...]:
        last = self._last
        if last is not None and last[0] is frames and last[1] is summaries:
            return last[2]
        out = self._extract(frames, summaries)
        self._last = (frames, summaries, out)
        return out

    def _extract(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> tuple[DnsEvent, ...]:
        ports, loop = self.ports, self.loopback
        out: list[DnsEvent] = []
        for frame, s in zip(frames, summaries, strict=True):
            if s.proto != PROTO_UDP or not s.payload_off or s.flags & F_LATER_FRAGMENT:
                continue
            if s.sport not in ports and s.dport not in ports:
                continue
            if s.direction == _IN and s.ifindex in loop:
                continue
            if s.flags & F_FRAGMENT:  # 先頭フラグメントだけでは、DNS として読み切れない
                out.append(DnsEvent(s.ts_ns, s.src, s.dst, s.sport, s.dport, DNS_FRAGMENT))
                continue
            want = min(s.payload_len, MAX_PARSE_BYTES)
            self.parsed += 1
            try:
                msg = parse_dns(frame.data[s.payload_off:s.payload_off + want])
            except DnsError:
                out.append(DnsEvent(s.ts_ns, s.src, s.dst, s.sport, s.dport, DNS_UNDECODABLE))
                continue
            q = msg.questions
            out.append(DnsEvent(s.ts_ns, s.src, s.dst, s.sport, s.dport, 0, msg.is_response, msg.rcode, q[0].name if q else "", bool(q),
                                len(frame.data) - s.payload_off < want, q[0].qtype if q else 0))
        return tuple(out)
