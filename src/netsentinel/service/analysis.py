"""相関・危険度順(Step 22)を、API に渡す形に組み立てる(Composition Root。api は detect を知らないので、ここで結ぶ)。"""

from __future__ import annotations

from netsentinel.api.routes import Analysis
from netsentinel.detect import DetectConfig
from netsentinel.detect.correlate import correlate, home_set
from netsentinel.detect.risk import rank_hosts


def build_analysis(cfg: DetectConfig) -> Analysis:
    home = home_set(cfg.home_nets)
    c = cfg.correlate
    return Analysis(incidents=lambda alerts: correlate(alerts, home, c), rank=lambda alerts, now_ns: rank_hosts(alerts, home, now_ns, c),
                    max_alerts=c.max_alerts, window_s=c.window_s, scoring={"half_life_s": c.half_life_s, "detector_cap": c.detector_cap})
