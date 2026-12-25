"""SYN flood の検知(パケットから)。

宛先 IP ごとに、1 秒ごとの「純粋な SYN」(SYN だけが立っている)の数を数え、syn_per_s 以上の秒が sustain_s 秒続いたら知らせる。
  * 1 秒だけの急増(ブラウザが一度に多数の接続を張る、など)は、持続の条件で除く。
  * 応答(SYN/ACK)の割合を一緒に見る: 宛先がほとんど答えていない(< 50%)なら、実際に溢れている可能性が高いので重大度を上げる。
    送信元が多数(many_sources 以上)のときも上げる(分散、または送信元を偽っている)。
  * 1 つの送信元が、同じ宛先の多数のポートへ送っている(= ポートスキャン)ときは、ここでは知らせない(port_scan の担当)。
    ただし送信元が 3 以上あるときは、スキャンではなく flood とみなす。
限界: 宛先が SYN cookie で全部に答えると、応答の割合では区別できない(レートだけで判断する)。1 秒に見る宛先は max_targets まで。
"""

from __future__ import annotations

from collections.abc import Sequence

from netsentinel.core.models import Alert, PacketSummary, RawFrame, Severity, evidence
from netsentinel.core.models.packet import F_LATER_FRAGMENT
from netsentinel.core.models.raw_frame import Direction
from netsentinel.detect.base import Detector, DetectContext, Emit, SecondClock, confidence_for
from netsentinel.detect.config import SynFloodConfig
from netsentinel.detect.netset import ip_text

_IN = Direction.IN
_SYN_MASK = 0x17  # FIN | SYN | RST | ACK
_SYN, _SYNACK = 0x02, 0x12
_SET_CAP = 1024  # 1 つの宛先について数える、送信元・ポートの種類の上限
_SCAN_PORTS = 20


class SynFloodDetector(Detector):
    name = "syn_flood"
    wants_packets = True

    def __init__(self, cfg: SynFloodConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self._cur: dict[bytes, list] = {}  # 宛先 → [SYN の数, 送信元の集合, ポートの集合]
        self._synack: dict[bytes, int] = {}  # SYN/ACK を返した側(= SYN の宛先) → 数
        self._streak: dict[bytes, tuple[int, int]] = {}  # 宛先 → (続いた秒数, 最後の秒)
        self._clock = SecondClock(self._close)
        self.overflow = 0  # 上限のために数えなかった宛先の延べ数

    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        loop = self.ctx.loopback_ifindexes
        cur, synack, cap = self._cur, self._synack, self.cfg.max_targets
        for s in [s for s in summaries if s.proto == 6 and s.tcp_flags & 2]:
            if s.flags & F_LATER_FRAGMENT or (loop and s.direction == _IN and s.ifindex in loop):
                continue
            kind = s.tcp_flags & _SYN_MASK
            if kind == _SYN:
                self._clock.advance(s.ts_ns)
                e = cur.get(s.dst)
                if e is None:
                    if len(cur) >= cap:
                        self.overflow += 1
                        continue
                    e = cur[s.dst] = [0, set(), set()]
                e[0] += 1
                if len(e[1]) < _SET_CAP:
                    e[1].add(s.src)
                if len(e[2]) < _SET_CAP:
                    e[2].add(s.dport)
            elif kind == _SYNACK:
                self._clock.advance(s.ts_ns)
                if s.src in synack or len(synack) < cap:
                    synack[s.src] = synack.get(s.src, 0) + 1

    def _close(self, sec: int) -> None:
        cfg = self.cfg
        streak: dict[bytes, tuple[int, int]] = {}
        for dst, (count, srcs, ports) in self._cur.items():
            if count < cfg.syn_per_s:
                continue
            prev = self._streak.get(dst)
            n = prev[0] + 1 if prev is not None and prev[1] == sec - 1 else 1
            streak[dst] = (n, sec)
            if n < cfg.sustain_s:
                continue
            if len(ports) >= _SCAN_PORTS and len(srcs) <= 2:
                continue  # 1〜2 台から多数のポートへ = スキャン(port_scan の担当)
            self._alert(dst, count, n, srcs, self._synack.get(dst, 0), sec)
        self._streak = streak
        self._cur.clear()  # 作り直さない: on_packets が、同じ辞書を持ったまま次の秒に進むため
        self._synack.clear()

    def _alert(self, dst: bytes, count: int, seconds: int, srcs: set, synacks: int, sec: int) -> None:
        cfg = self.cfg
        ratio = synacks / count
        distributed = len(srcs) != 1
        many = len(srcs) >= cfg.many_sources
        high = many or ratio < 0.5
        dst_t = ip_text(dst)
        src_t = "" if distributed else ip_text(next(iter(srcs)))
        who = (f"{len(srcs)}{'以上' if len(srcs) >= _SET_CAP else ''} 種類の送信元から" if distributed else f"{src_t} から")
        msg = (f"{dst_t} へ、{who} 毎秒 約 {count} 個の SYN が {seconds} 秒以上続いています"
               f"(応答 {ratio:.0%}): SYN flood の疑い")
        self._emit(Alert((sec + 1) * 1_000_000_000 - 1, self.name, "distributed" if distributed else "single_source",
                         Severity.HIGH if high else Severity.MEDIUM, src_t, dst_t, msg,
                         {"syn_per_s": count, "seconds": seconds, "sources": len(srcs), "synack_per_s": synacks,
                          "response_ratio": round(ratio, 3), "threshold": cfg.syn_per_s, "sustain_s": cfg.sustain_s,
                          **evidence(observed=count, threshold=cfg.syn_per_s, unit="SYN/秒", window_s=seconds,
                                     features={"sources": len(srcs), "synack_per_s": synacks, "response_ratio": round(ratio, 3)})},
                         confidence=confidence_for(count, cfg.syn_per_s)))

    def tick(self, now_ns: int) -> None:
        self._clock.tick(now_ns)

    def close(self) -> None:
        self._clock.flush()

    def tracked(self) -> int:
        return len(self._cur) + len(self._streak)
