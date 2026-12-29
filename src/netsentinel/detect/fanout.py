"""外部への大量接続の検知(内部ホストごとの集計から)。

内部ホスト 1 台が、直近 window_s 秒ほどのあいだに、min_peers 台以上の違う外部アドレスと通信した。
port_scan の横方向は「応答の無い短い接続」だけを数えるので、応答があった通信(感染したホストが多数の相手へ接続する、
外部のサービスを総当たりで調べる、など)はこちらで見る。相手の数は集計(FeatureAggregator)が上限つきで数えている。
"""

from __future__ import annotations

import math
from collections.abc import Collection

from netsentinel.core.models import Alert, Severity, evidence
from netsentinel.detect.aggregate import FeatureAggregator
from netsentinel.detect.base import DetectContext, Detector, Emit, confidence_for
from netsentinel.detect.config import FanoutConfig
from netsentinel.detect.netset import ip_text

_HIGH_FACTOR = 3  # しきい値の何倍から重大度を HIGH にするか


class FanoutDetector(Detector):
    name = "fanout"
    key_by_dst = False
    wants_features = True

    def __init__(self, cfg: FanoutConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        if ctx.features is not None:  # 集計の上限が、しきい値より小さくならないようにする
            ctx.features.require_peers(cfg.min_peers, cfg.window_s, want=cfg.min_peers * _HIGH_FACTOR)

    def on_features(self, features: FeatureAggregator, hosts: Collection[bytes], now_ns: int) -> None:
        cfg = self.cfg
        slots = max(1, math.ceil(cfg.window_s / features.cfg.slot_s))
        for host in hosts:
            ub = features.upper_bounds(host)  # まず O(1) の上限で、届きそうなホストだけに絞る
            if ub is None or ub[2] < cfg.min_peers:
                continue
            f = features.features(host, last_slots=slots, distinct=False)
            if f is None or f.peers < cfg.min_peers:
                continue
            f = features.features(host, last_slots=slots)
            if f is None or f.peers < cfg.min_peers:
                continue
            n = f.peers
            at_least = "以上" if f.peers_capped else ""
            self._emit(Alert(
                now_ns, self.name, "many_peers", Severity.MEDIUM if n < cfg.min_peers * _HIGH_FACTOR else Severity.HIGH, ip_text(host), "",
                f"{ip_text(host)} が、約 {f.window_s} 秒に {n} 台{at_least}の違う外部アドレスと通信しました: 感染・探索・P2P などの可能性",
                {"peers": n, "window_s": f.window_s, "threshold": cfg.min_peers,
                 **evidence(observed=n, threshold=cfg.min_peers, unit="台", window_s=f.window_s,
                            features={"peers_capped": f.peers_capped, "ports": f.ports, "attempts": f.attempts, "bytes_out": f.ext_bytes_out})},
                confidence=confidence_for(n, cfg.min_peers)))
