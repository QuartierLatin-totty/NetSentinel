"""送信量の急増の検知(固定しきい値。内部ホストごとの集計から)。

内部ホスト 1 台が、直近 window_s 秒ほどのあいだに、外部へ min_bytes_out バイト以上を送った。フローは終わるか 30 分ごとにしか出ないので、
パケットから時間窓で数えて、送っている最中に気づく。LAN の中の通信は数えない。普段の量との比較(基準線)は Step 18。
"""

from __future__ import annotations

import math
from collections.abc import Collection

from netsentinel.core.models import Alert, Severity, evidence
from netsentinel.detect.aggregate import FeatureAggregator
from netsentinel.detect.base import DetectContext, Detector, Emit, confidence_for
from netsentinel.detect.config import VolumeConfig
from netsentinel.detect.netset import ip_text


def human_bytes(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


class VolumeDetector(Detector):
    name = "volume"
    key_by_dst = False
    wants_features = True

    def __init__(self, cfg: VolumeConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s

    def on_features(self, features: FeatureAggregator, hosts: Collection[bytes], now_ns: int) -> None:
        cfg = self.cfg
        slots = max(1, math.ceil(cfg.window_s / features.cfg.slot_s))
        for host in hosts:
            ub = features.upper_bounds(host)
            if ub is None or ub[0] < cfg.min_bytes_out:
                continue
            f = features.features(host, last_slots=slots, distinct=False)  # 種類の数は使わない(重複の除去は省く)
            if f is None or f.ext_bytes_out < cfg.min_bytes_out:
                continue
            n = f.ext_bytes_out
            self._emit(Alert(
                now_ns, self.name, "high_upload", Severity.MEDIUM if n < cfg.min_bytes_out * 3 else Severity.HIGH, ip_text(host), "",
                f"{ip_text(host)} が、約 {f.window_s} 秒に外部へ {human_bytes(n)} を送りました(平均 {n * 8 / f.window_s / 1e6:.1f} Mbit/s): "
                "バックアップ・アップロードでなければ、情報の持ち出しの可能性",
                {"bytes_out": n, "window_s": f.window_s, "threshold": cfg.min_bytes_out,
                 **evidence(observed=n, threshold=cfg.min_bytes_out, unit="バイト", window_s=f.window_s,
                            features={"peers": f.peers, "peers_capped": f.peers_capped, "packets_out": f.packets_out, "bytes_in": f.ext_bytes_in})},
                confidence=confidence_for(n, cfg.min_bytes_out)))
