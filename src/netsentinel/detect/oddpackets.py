"""形のおかしいパケットの検知(パケットから)。

odd_tcp_flags: 同じ送信元の、ありえない TCP フラグの組み合わせが window_s 秒に min_flag_packets 個以上。
    フラグ無し(NULL)・FIN+PSH+URG(Xmas)・SYN+FIN・SYN+RST は、正常な TCP 実装は送らない。スキャナや OS 判別の探りで使われる。
    切れた(snaplen)・壊れた・先頭でないフラグメントのパケットは、フラグを信用できないので数えない。
udp_scan: 同じ相手へ、同じ機器から「ポートに到達できない」の ICMP(ICMPv4 type 3 code 3 / ICMPv6 type 1 code 4)が window_s 秒に
    min_unreachable 個以上。UDP スキャンを受けると、閉じたポートからこの応答が返る(アラートの送信元 = スキャンした側、宛先 = 応答した側)。
状態は上限つき(送信元・組の数)。時刻はパケットの時刻。
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Sequence

from netsentinel.core.models import Alert, PacketSummary, RawFrame, Severity, evidence
from netsentinel.core.models.packet import F_LATER_FRAGMENT, F_MALFORMED, F_TRUNCATED, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG
from netsentinel.detect.base import NS, DetectContext, Detector, Emit, confidence_for
from netsentinel.detect.config import OddPacketConfig
from netsentinel.detect.netset import ip_text

_UNTRUSTED = F_TRUNCATED | F_MALFORMED | F_LATER_FRAGMENT
_XMAS = TCP_FIN | TCP_PSH | TCP_URG


def odd_flag_name(flags: int) -> str:
    """ありえない TCP フラグの組み合わせなら、その名前。正常なら ""。"""
    if flags == 0:
        return "NULL"
    if flags & (TCP_SYN | TCP_FIN) == (TCP_SYN | TCP_FIN):
        return "SYN+FIN"
    if flags & (TCP_SYN | TCP_RST) == (TCP_SYN | TCP_RST):
        return "SYN+RST"
    if flags & _XMAS == _XMAS:
        return "XMAS"
    return ""


class OddPacketDetector(Detector):
    name = "odd_packets"
    key_by_dst = False
    wants_packets = True

    def __init__(self, cfg: OddPacketConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self._window_ns = int(cfg.window_s * NS)
        self._flags: OrderedDict[bytes, deque] = OrderedDict()  # 送信元 → (時刻, フラグの名前)
        self._unreach: OrderedDict[tuple[bytes, bytes], deque] = OrderedDict()  # (応答した側, スキャンした側) → 時刻

    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        for s in summaries:
            if s.proto == PROTO_TCP:
                if s.flags & _UNTRUSTED or not s.payload_off:  # payload_off = 0: L4 を読めていない
                    continue
                name = odd_flag_name(s.tcp_flags)
                if name:
                    self._on_odd_flags(s, name)
            elif (s.proto == PROTO_ICMP and s.icmp_type == 3 and s.icmp_code == 3) or (s.proto == PROTO_ICMPV6 and s.icmp_type == 1 and s.icmp_code == 4):
                if not s.flags & _UNTRUSTED:
                    self._on_unreachable(s)

    def _window(self, table: OrderedDict, key: object, ts: int, item: object, limit: int) -> deque:
        """key の窓(古い順の deque)に item を足し、窓の外と、上限(limit の 4 倍)を超えた分を捨てる。key の数にも上限がある。"""
        q = table.get(key)
        if q is None:
            if len(table) >= self.cfg.max_sources:
                table.popitem(last=False)
            q = table[key] = deque()
        else:
            table.move_to_end(key)
        q.append(item)
        cutoff = ts - self._window_ns
        while q and q[0][0] < cutoff:
            q.popleft()
        while len(q) > limit * 4:
            q.popleft()
        return q

    def _on_odd_flags(self, s: PacketSummary, name: str) -> None:
        cfg = self.cfg
        q = self._window(self._flags, s.src, s.ts_ns, (s.ts_ns, name), cfg.min_flag_packets)
        if len(q) < cfg.min_flag_packets:
            return
        n = len(q)
        kinds = sorted({k for _t, k in q})
        self._emit(Alert(
            s.ts_ns, self.name, "odd_tcp_flags", Severity.MEDIUM if n < cfg.min_flag_packets * 6 else Severity.HIGH, ip_text(s.src), ip_text(s.dst),
            f"{ip_text(s.src)} が、ありえない TCP フラグの組み合わせ({', '.join(kinds)})のパケットを {cfg.window_s:g} 秒に {n} 個送りました: スキャン・OS 判別の探り",
            {"packets": n, "kinds": kinds, "window_s": cfg.window_s, "threshold": cfg.min_flag_packets,
             **evidence(observed=n, threshold=cfg.min_flag_packets, unit="個", window_s=cfg.window_s, features={"kinds": kinds})},
            confidence=confidence_for(n, cfg.min_flag_packets)))

    def _on_unreachable(self, s: PacketSummary) -> None:
        cfg = self.cfg
        q = self._window(self._unreach, (s.src, s.dst), s.ts_ns, (s.ts_ns, ), cfg.min_unreachable)
        n = len(q)
        if n < cfg.min_unreachable:
            return
        self._emit(Alert(
            s.ts_ns, self.name, "udp_scan", Severity.MEDIUM if n < cfg.min_unreachable * 3 else Severity.HIGH, ip_text(s.dst), ip_text(s.src),
            f"{ip_text(s.src)} が、{ip_text(s.dst)} へ「ポートに到達できない」(ICMP)を {cfg.window_s:g} 秒に {n} 個返しました: {ip_text(s.dst)} による UDP ポートスキャンの可能性",
            {"unreachable": n, "window_s": cfg.window_s, "threshold": cfg.min_unreachable,
             **evidence(observed=n, threshold=cfg.min_unreachable, unit="個", window_s=cfg.window_s)},
            confidence=confidence_for(n, cfg.min_unreachable)))

    def tracked(self) -> int:
        return len(self._flags) + len(self._unreach)
