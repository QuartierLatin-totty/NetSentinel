"""Statistics Layer: 時間バケット、上限付き Top-N、DNS 統計、監視の健全性。core と analysis にだけ依存する。

PacketConsumer(TrafficStats / DnsStats)は AnalysisSink に渡す。結果は `snapshot()` で読む(UI・API・DB 用の不変オブジェクト)。
"""

from netsentinel.stats.config import HealthConfig, StatsConfig
from netsentinel.stats.dns_stats import DnsStats
from netsentinel.stats.health import HealthMonitor, HealthSample
from netsentinel.stats.topn import BoundedCounter, WindowedTop
from netsentinel.stats.traffic import TrafficStats

__all__ = ["BoundedCounter", "DnsStats", "HealthConfig", "HealthMonitor", "HealthSample", "StatsConfig", "TrafficStats",
           "WindowedTop"]
