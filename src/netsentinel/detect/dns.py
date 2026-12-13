"""DNS の異常の検知(UDP/53 のパケットから)。TCP 上の DNS は対象外。

  nxdomain_burst: 1 台が受け取った「存在しない名前」の応答が、window_s 秒に nxdomain_burst 回以上で、そのうち半分以上が違う名前
                  (DGA: ランダムなドメインを次々に引く)。同じ名前の繰り返しは、不具合であって DGA ではないので数えない。
  odd_names:      長すぎる名前、または長くランダムに見えるラベル(エントロピーが高く、ハイフンで単語をつないだ形ではない)の問い合わせが window_s 秒に odd_names 回以上
                  (DNS トンネル: データを名前に載せる)。ignore_suffixes の名前は除く。
  query_flood:    1 台の問い合わせが 1 秒に queries_per_s 回以上、sustain_s 秒続く。
名前は攻撃者が決められるので、状態は上限つき(クライアント数)で、名前そのものは保存しない(アラートには短い例だけ)。
"""

from __future__ import annotations

import math
from collections import OrderedDict, deque
from collections.abc import Sequence
from dataclasses import dataclass, field

from netsentinel.analysis.dns import parse_dns
from netsentinel.core.errors import DnsError
from netsentinel.core.models import Alert, PacketSummary, RawFrame, Severity
from netsentinel.core.models.packet import F_FRAGMENT, F_LATER_FRAGMENT
from netsentinel.core.models.raw_frame import Direction
from netsentinel.detect.base import NS, Detector, DetectContext, Emit, SecondClock
from netsentinel.detect.config import DnsAnomalyConfig
from netsentinel.detect.netset import ip_text

_IN = Direction.IN
_MAX_PARSE_BYTES = 1500
_RCODE_NXDOMAIN = 3
_SAMPLE_MAX = 3


def entropy_bits(text: str) -> float:
    """1 文字あたりのシャノンエントロピー(ビット)。"""
    if not text:
        return 0.0
    n = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def odd_reason(name: str, cfg: DnsAnomalyConfig) -> str:
    """名前が「トンネルらしい」理由("" = 普通)。"""
    if len(name) > cfg.max_name_len:
        return "long_name"
    for label in name.split("."):
        # ハイフンが多いもの(10% 以上)は、単語をつないだ名前(長い記事の URL のようなホスト名)で、データではない
        if len(label) >= cfg.long_label_len and label.count("-") * 10 < len(label) and entropy_bits(label.lower()) >= cfg.entropy_bits:
            return "random_label"
    return ""


@dataclass(slots=True)
class _Client:
    nx: deque = field(default_factory=deque)  # (ts_ns, 名前のハッシュ)
    odd: deque = field(default_factory=deque)  # ts_ns
    samples: list = field(default_factory=list)  # 最近の怪しい名前の例(短く)
    latest: int = 0


class DnsAnomalyDetector(Detector):
    name = "dns"
    wants_packets = True

    def __init__(self, cfg: DnsAnomalyConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self._window_ns = int(cfg.window_s * NS)
        self._suffixes = tuple(sx.lower().strip(".") for sx in cfg.ignore_suffixes)
        self._clients: OrderedDict[bytes, _Client] = OrderedDict()
        self._qcount: dict[bytes, int] = {}
        self._qstreak: dict[bytes, tuple[int, int]] = {}
        self._clock = SecondClock(self._close_second)
        self.undecodable = 0

    # ------------------------------------------------------------ パケット
    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        loop = self.ctx.loopback_ifindexes
        for frame, s in [(f, s) for f, s in zip(frames, summaries, strict=True)
                         if s.proto == 17 and s.payload_off and (s.dport == 53 or s.sport == 53)]:
            if s.flags & (F_LATER_FRAGMENT | F_FRAGMENT) or (loop and s.direction == _IN and s.ifindex in loop):
                continue
            try:
                msg = parse_dns(frame.data[s.payload_off:s.payload_off + min(s.payload_len, _MAX_PARSE_BYTES)])
            except DnsError:
                self.undecodable += 1
                continue
            qname = msg.questions[0].name if msg.questions else ""
            if not msg.is_response:
                if s.dport == 53:
                    self._on_query(s, qname)
            elif msg.rcode == _RCODE_NXDOMAIN and s.sport == 53:
                self._on_nxdomain(s, qname)

    def _client(self, addr: bytes, ts: int) -> _Client:
        c = self._clients.get(addr)
        if c is None:
            if len(self._clients) >= self.cfg.max_clients:
                self._clients.popitem(last=False)
            c = self._clients[addr] = _Client()
        else:
            self._clients.move_to_end(addr)
        if ts > c.latest:
            c.latest = ts
        return c

    def _on_query(self, s: PacketSummary, qname: str) -> None:
        cfg = self.cfg
        client = s.src
        self._clock.advance(s.ts_ns)
        if client in self._qcount or len(self._qcount) < cfg.max_clients:
            self._qcount[client] = self._qcount.get(client, 0) + 1
        if not qname:
            return
        lower = qname.lower().rstrip(".")
        if self._suffixes and lower.endswith(self._suffixes):
            return
        reason = odd_reason(lower, cfg)
        if not reason:
            return
        c = self._client(client, s.ts_ns)
        cutoff = c.latest - self._window_ns
        while c.odd and c.odd[0] < cutoff:
            c.odd.popleft()
        c.odd.append(s.ts_ns)
        if len(c.odd) > cfg.odd_names * 4:
            c.odd.popleft()
        c.samples.append(lower[:80])
        del c.samples[:-_SAMPLE_MAX]
        if len(c.odd) >= cfg.odd_names:
            n = len(c.odd)
            self._emit(Alert(
                s.ts_ns, self.name, "odd_names", Severity.MEDIUM if n < cfg.odd_names * 3 else Severity.HIGH, ip_text(client), ip_text(s.dst),
                f"{ip_text(client)} が、長い / ランダムに見える名前を {cfg.window_s:g} 秒に {n} 回以上問い合わせています: DNS トンネルの疑い",
                {"count": n, "window_s": cfg.window_s, "threshold": cfg.odd_names, "reason": reason, "samples": list(c.samples)}))

    def _on_nxdomain(self, s: PacketSummary, qname: str) -> None:
        cfg = self.cfg
        client = s.dst  # 応答の宛先 = 問い合わせた側
        c = self._client(client, s.ts_ns)
        cutoff = c.latest - self._window_ns
        while c.nx and c.nx[0][0] < cutoff:
            c.nx.popleft()
        c.nx.append((s.ts_ns, hash(qname.lower())))
        if len(c.nx) > cfg.nxdomain_burst * 4:
            c.nx.popleft()
        n = len(c.nx)
        if n < cfg.nxdomain_burst:
            return
        distinct = len({h for _t, h in c.nx})
        if distinct * 2 < n:
            return
        self._emit(Alert(
            s.ts_ns, self.name, "nxdomain_burst", Severity.MEDIUM if n < cfg.nxdomain_burst * 3 else Severity.HIGH, ip_text(client), ip_text(s.src),
            f"{ip_text(client)} が、存在しない名前(NXDOMAIN)の応答を {cfg.window_s:g} 秒に {n} 回(うち {distinct} 種類の名前)受け取りました: DGA 型のマルウェアの疑い",
            {"count": n, "distinct_names": distinct, "window_s": cfg.window_s, "threshold": cfg.nxdomain_burst}))

    # ------------------------------------------------------------ 1 秒ごと(問い合わせの洪水)
    def _close_second(self, sec: int) -> None:
        cfg = self.cfg
        streak: dict[bytes, tuple[int, int]] = {}
        for client, count in self._qcount.items():
            if count < cfg.queries_per_s:
                continue
            prev = self._qstreak.get(client)
            n = prev[0] + 1 if prev is not None and prev[1] == sec - 1 else 1
            streak[client] = (n, sec)
            if n >= cfg.sustain_s:
                self._emit(Alert(
                    (sec + 1) * NS - 1, self.name, "query_flood", Severity.MEDIUM, ip_text(client), "",
                    f"{ip_text(client)} が毎秒 約 {count} 回の DNS 問い合わせを {n} 秒以上続けています",
                    {"queries_per_s": count, "seconds": n, "threshold": cfg.queries_per_s}))
        self._qstreak = streak
        self._qcount = {}

    def tick(self, now_ns: int) -> None:
        self._clock.tick(now_ns)
        cutoff = now_ns - self._window_ns
        while self._clients:
            key, c = next(iter(self._clients.items()))
            if c.latest >= cutoff:
                break
            del self._clients[key]

    def close(self) -> None:
        self._clock.flush()

    def tracked(self) -> int:
        return len(self._clients) + len(self._qcount)
