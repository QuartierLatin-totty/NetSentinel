"""悪性 IP との通信の検知(パケットから)。

バッチごとに、含まれる送信元・宛先アドレスの「種類」だけを集合にして一覧と照合する(1 パケットずつ照合しない)ので、
通信が多くても、照合の回数は「バッチ内のアドレスの種類数」で済む。一致したときだけ、そのバッチのパケットを調べる。
向きの判定: TCP の SYN(純粋)があれば、その送信側が接続を始めた側(outbound = 内部 → 一覧、inbound = 一覧 → 内部)。
SYN が見えなければ(途中から見た)、向きは分からないので "contact"。同じアドレスの報告は report_every_s 秒に 1 回まで。
"""

from __future__ import annotations

import logging
from collections import OrderedDict
from collections.abc import Sequence
from operator import attrgetter

from netsentinel.core.models import Alert, Confidence, PacketSummary, RawFrame, Severity, evidence
from netsentinel.core.models.raw_frame import Direction
from netsentinel.detect.base import NS, Detector, DetectContext, Emit
from netsentinel.detect.config import BadIpConfig
from netsentinel.detect.iplist import load_ip_list
from netsentinel.detect.netset import IpSet, ip_text

log = logging.getLogger("netsentinel.detect")
_SRC, _DST = attrgetter("src"), attrgetter("dst")
REPORT_EVERY_S = 60.0
_MAX_REPORTED = 10_000


class BadIpDetector(Detector):
    name = "bad_ip"
    wants_packets = True

    def __init__(self, cfg: BadIpConfig, emit: Emit, ctx: DetectContext, *, bad: IpSet | None = None) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        if bad is None:
            bad = IpSet(max_entries=cfg.max_entries)
            for path in cfg.files:
                st = load_ip_list(path, bad)
                log.info("悪性 IP の一覧を読みました: %s(%d 件)", path, st.entries)
                if st.skipped:
                    log.warning("悪性 IP の一覧 %s: 読めない行が %d 行ありました(例: %s)", path, st.skipped, " / ".join(st.examples))
            bad.freeze()
        self.bad = bad
        self._reported: OrderedDict[bytes, int] = OrderedDict()
        self.hits = 0

    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        if not summaries:
            return
        bad = self.bad
        loop = self.ctx.loopback_ifindexes
        addrs = set(map(_SRC, summaries))
        addrs.update(map(_DST, summaries))
        hits = [a for a in addrs if a and a in bad]
        if not hits:
            return
        every = int(REPORT_EVERY_S * NS)
        for a in hits:
            first = next((s for s in summaries if (s.src == a or s.dst == a)
                          and not (loop and s.direction == Direction.IN and s.ifindex in loop)), None)
            if first is None:
                continue
            last = self._reported.get(a)
            if last is not None and abs(first.ts_ns - last) < every:
                continue
            self._reported[a] = first.ts_ns
            self._reported.move_to_end(a)
            while len(self._reported) > _MAX_REPORTED:
                self._reported.popitem(last=False)
            self._report(a, summaries)

    def _report(self, a: bytes, summaries: Sequence[PacketSummary]) -> None:
        syn = next((s for s in summaries if s.proto == 6 and s.tcp_flags & 0x17 == 0x02 and (s.src == a or s.dst == a)), None)
        pkt = syn or next(s for s in summaries if s.src == a or s.dst == a)
        self.hits += 1
        if syn is not None:
            if syn.dst == a:
                kind, sev, src, dst, conf = "outbound", Severity.HIGH, syn.src, a, Confidence.HIGH
                msg = f"{ip_text(src)} が、悪性 IP の一覧にある {ip_text(a)}:{syn.dport} へ接続を始めました"
            else:
                kind, sev, src, dst, conf = "inbound", Severity.LOW, a, syn.dst, Confidence.HIGH
                msg = f"悪性 IP の一覧にある {ip_text(a)} が、{ip_text(syn.dst)}:{syn.dport} へ接続を始めました"
        else:
            other = pkt.dst if pkt.src == a else pkt.src
            kind, sev, src, dst, conf = "contact", Severity.MEDIUM, a, other, Confidence.MEDIUM  # 向きが分からない分、確信度を下げる
            msg = f"悪性 IP の一覧にある {ip_text(a)} と、{ip_text(other)} が通信しています(接続の開始は見ていないので、向きは不明)"
        self._emit(Alert(pkt.ts_ns, self.name, kind, sev, ip_text(src), ip_text(dst), msg,
                         {"listed": ip_text(a), "proto": pkt.proto, "sport": pkt.sport, "dport": pkt.dport, "list_size": len(self.bad),
                          **evidence(features={"listed": ip_text(a), "direction_known": syn is not None}, list_size=len(self.bad))},
                         confidence=conf))

    def tracked(self) -> int:
        return len(self._reported)
