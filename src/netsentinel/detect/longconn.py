"""長時間の外部接続の検知(フローから)。**既定は無効**(正当な常時接続が多い)。

内部ホストと外部アドレスの通信が min_duration_s 秒以上続いている。フローは長く続くと active_timeout(既定 30 分)ごとに区切って出力されるので、
区切りごとに「最初の区間の開始から、いまの区間の終わりまで」を数える(判定の細かさは 30 分)。終わったフローは忘れる。
"""

from __future__ import annotations

from collections import OrderedDict

from netsentinel.core.models import Alert, Confidence, EndReason, FlowRecord, Severity, evidence
from netsentinel.detect.base import DetectContext, Detector, Emit
from netsentinel.detect.config import LongConnConfig
from netsentinel.detect.netset import ip_text


class LongConnDetector(Detector):
    name = "long_conn"
    key_by_dst = True
    wants_flows = True

    def __init__(self, cfg: LongConnConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self._ignore = frozenset(cfg.ignore_ports)
        self._first: OrderedDict[int, int] = OrderedDict()  # flow_id → 最初の区間の開始時刻

    def on_flow(self, record: FlowRecord) -> None:
        cfg = self.cfg
        fid = record.flow_id
        first = self._first.get(fid)
        if first is None:
            first = record.start_ns
        if record.end_reason is EndReason.ACTIVE_TIMEOUT:  # まだ続いている: 開始時刻を覚えておく
            self._first[fid] = first
            self._first.move_to_end(fid)
            while len(self._first) > cfg.max_flows:
                self._first.popitem(last=False)
        else:
            self._first.pop(fid, None)
        if not record.answered or record.server_port in self._ignore:
            return
        home = self.ctx.home
        c_home, s_home = record.client_addr in home, record.server_addr in home
        if c_home == s_home:  # 内部どうし・外部どうしは対象外
            return
        total = (record.end_ns - first) / 1e9
        if total < cfg.min_duration_s:
            return
        inner, outer = (record.client_addr, record.server_addr) if c_home else (record.server_addr, record.client_addr)
        hours = total / 3600
        self._emit(Alert(
            record.end_ns, self.name, "long_lived", Severity.LOW, ip_text(inner), ip_text(outer),
            f"{ip_text(inner)} と外部 {ip_text(outer)}(ポート {record.server_port})の通信が、{hours:.1f} 時間以上続いています: 正当な常時接続でなければ、遠隔操作の可能性",
            {"duration_s": round(total), "port": record.server_port, "proto": record.proto, "threshold": cfg.min_duration_s,
             **evidence(observed=round(total), threshold=cfg.min_duration_s, unit="秒", window_s=round(total),
                        features={"port": record.server_port, "bytes": record.bytes})},
            confidence=Confidence.LOW,  # 長い = 悪意、ではない。いつも低
            subject=f"{record.server_port}/{'tcp' if record.proto == 6 else 'udp' if record.proto == 17 else record.proto}"))

    def tracked(self) -> int:
        return len(self._first)
