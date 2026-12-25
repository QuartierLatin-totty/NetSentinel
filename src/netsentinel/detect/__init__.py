"""検知層(Detection Layer): パケット・フローを見て、疑わしい通信をアラートにする。

入力は PacketSummary / FlowRecord だけ(PacketConsumer / FlowExporter として並ぶ)。保存・API・画面は知らない
(アラートは `on_alert` に渡す。受け取る側は Service が決める)。**検知は読み取り専用**: 通信を止める・変える処理は、
このプロセスには無い(自動対処は Step 14 で、権限を分けた別プロセスに置く)。
"""

from netsentinel.detect.config import (
    AggregateConfig,
    BadIpConfig,
    BadNameConfig,
    BaselineConfig,
    BeaconConfig,
    ConnFailConfig,
    CorrelateConfig,
    DetectConfig,
    DnsAnomalyConfig,
    DnsDomainConfig,
    DnsServerConfig,
    FanoutConfig,
    HistoryConfig,
    Ja4Config,
    LongConnConfig,
    OddPacketConfig,
    PortScanConfig,
    SynFloodConfig,
    TlsConfig,
    VolumeConfig,
)
from netsentinel.detect.engine import DetectionEngine, DetectStats

__all__ = ["AggregateConfig", "BadIpConfig", "BadNameConfig", "BaselineConfig", "BeaconConfig", "ConnFailConfig", "CorrelateConfig", "DetectConfig", "DetectStats", "DetectionEngine",
           "DnsAnomalyConfig", "DnsDomainConfig", "DnsServerConfig", "FanoutConfig", "Ja4Config", "LongConnConfig", "OddPacketConfig", "PortScanConfig", "SynFloodConfig", "TlsConfig", "VolumeConfig"]
