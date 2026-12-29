"""相関・危険度順(Step 22)を、API に渡す形に組み立てる(Composition Root。api は detect を知らないので、ここで結ぶ)。"""

from __future__ import annotations

from netsentinel.api.routes import Analysis
from netsentinel.detect import DetectConfig
from netsentinel.detect.correlate import correlate, home_set
from netsentinel.detect.netset import HomeNets
from netsentinel.detect.risk import rank_hosts


def build_analysis(cfg: DetectConfig, home: HomeNets | None = None) -> Analysis:
    """home: 検知が使っている「内部」の範囲(動いている間に足されたプレフィックスも反映される)。無ければ設定から作る。"""
    nets = home if home is not None else home_set(cfg.home_nets)
    c = cfg.correlate
    return Analysis(incidents=lambda alerts: correlate(alerts, nets, c), rank=lambda alerts, now_ns: rank_hosts(alerts, nets, now_ns, c),
                    max_alerts=c.max_alerts, window_s=c.window_s, scoring={"half_life_s": c.half_life_s, "detector_cap": c.detector_cap})
