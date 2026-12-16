"""ビーコニングの検知(フローの記録から)。

内部の機器 → 外部の同じ (アドレス, ポート, プロトコル) への接続の開始時刻を覚え、間隔がほぼ一定なら知らせる。
  * 間隔のそろい具合 = 「中央値からの絶対偏差の中央値(MAD) / 中央値」(外れ値が 1〜2 回あっても崩れない。標準偏差より頑丈)。
  * min_interval_s より近い接続は同じ「まとまり」とみなし 1 回と数える(並列接続・再試行)。
  * 内部 → 外部だけ(外部から来る定期的な接続は、スキャナ・監視サービスで、感染の兆候ではない)。
  * DNS・NTP・mDNS・DHCP などの、もともと周期的なポートは除外(設定で変えられる)。
正規の通信にも周期的なものは多い(OS の更新確認、メールの定期取得、死活監視)。「疑い」として出し、許可リストで運用する。
"""

from __future__ import annotations

import statistics
from collections import OrderedDict, deque

from netsentinel.core.models import Alert, Confidence, FlowRecord, Severity, evidence
from netsentinel.detect.base import NS, Detector, DetectContext, Emit
from netsentinel.detect.config import BeaconConfig
from netsentinel.detect.netset import ip_text

_PROTO = {6: "tcp", 17: "udp"}


class _Pair:
    __slots__ = ("alerted", "c2s", "last", "times")

    def __init__(self, maxlen: int) -> None:
        self.times: deque[int] = deque(maxlen=maxlen)
        self.c2s: deque[int] = deque(maxlen=maxlen)
        self.last = 0
        self.alerted = False  # いまの規則性について、すでに知らせた(崩れるまで、同じことを何度も知らせない)


def regularity(times: list[int]) -> tuple[float, float]:
    """(間隔の中央値[秒], ばらつき)。ばらつき = MAD / 中央値。間隔が 2 個未満なら (0, inf)。"""
    if len(times) < 3:
        return 0.0, float("inf")
    gaps = [(b - a) / NS for a, b in zip(times, times[1:], strict=False)]
    med = statistics.median(gaps)
    if med <= 0:
        return 0.0, float("inf")
    mad = statistics.median(abs(g - med) for g in gaps)
    return med, mad / med


class BeaconDetector(Detector):
    name = "beacon"
    wants_flows = True

    def __init__(self, cfg: BeaconConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self._ignore = frozenset(cfg.ignore_ports)
        self._min_gap_ns = int(cfg.min_interval_s * NS)
        self._expire_ns = int(cfg.expire_s * NS)
        self._pairs: OrderedDict[tuple[bytes, bytes, int, int], _Pair] = OrderedDict()

    def on_flow(self, r: FlowRecord) -> None:
        if r.proto not in _PROTO or r.server_port in self._ignore or r.midstream:
            return
        home = self.ctx.home
        if r.client_addr not in home or r.server_addr in home:
            return
        cfg = self.cfg
        key = (r.client_addr, r.server_addr, r.server_port, r.proto)
        pair = self._pairs.get(key)
        if pair is None:
            if len(self._pairs) >= cfg.max_pairs:
                self._pairs.popitem(last=False)
            pair = self._pairs[key] = _Pair(cfg.max_events)
        else:
            self._pairs.move_to_end(key)
        ts = r.start_ns
        if pair.times and ts - pair.times[-1] < self._min_gap_ns:
            pair.last = max(pair.last, r.end_ns)
            return  # 同じまとまり(順序が前後したものも、ここで捨てる)
        pair.times.append(ts)
        pair.c2s.append(r.c2s_bytes)
        pair.last = max(pair.last, r.end_ns)
        if len(pair.times) < cfg.min_events:
            return
        median, jitter = regularity(list(pair.times))
        regular = cfg.min_interval_s <= median <= cfg.max_interval_s and jitter <= cfg.max_jitter
        if not regular:
            pair.alerted = False
        elif not pair.alerted:
            pair.alerted = True
            tight = jitter <= cfg.max_jitter / 3
            src, dst = ip_text(r.client_addr), ip_text(r.server_addr)
            proto = _PROTO[r.proto]
            self._emit(Alert(
                ts, self.name, proto, Severity.MEDIUM if tight else Severity.LOW, src, dst,
                f"{src} が {dst}:{r.server_port}/{proto} へ、約 {median:g} 秒おきに規則的に接続しています"
                f"({len(pair.times)} 回、ばらつき {jitter:.0%}): ビーコニングの疑い",
                {"port": r.server_port, "events": len(pair.times), "median_interval_s": round(median, 3), "jitter": round(jitter, 4),
                 "max_jitter": cfg.max_jitter, "median_c2s_bytes": int(statistics.median(pair.c2s)),
                 **evidence(observed=len(pair.times), threshold=cfg.min_events, unit="回", window_s=round(pair.times[-1] / 1e9 - pair.times[0] / 1e9, 1),
                            features={"median_interval_s": round(median, 3), "jitter": round(jitter, 4), "max_jitter": cfg.max_jitter})},
                confidence=Confidence.HIGH if tight and len(pair.times) >= cfg.min_events * 3 else Confidence.MEDIUM if tight else Confidence.LOW))

    def tick(self, now_ns: int) -> None:
        cutoff = now_ns - self._expire_ns
        while self._pairs:
            key, pair = next(iter(self._pairs.items()))
            if pair.last >= cutoff:
                break
            del self._pairs[key]

    def tracked(self) -> int:
        return len(self._pairs)
