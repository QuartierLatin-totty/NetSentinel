"""基準線からの逸脱の検知(Step 18)。ホストごとの 1 時間の「外部への送信量」と「接続先の数」が、そのホスト自身の普段(直近の通信のあった時間の
中央値と MAD)から大きく外れたときに知らせる。固定しきい値の volume / fanout と違い、**その機器にとっての普段**と比べる。

  * 学習中のホスト(初めて見てから learning_hours 時間以内)と、通信のあった時間が min_samples 未満のホストは判定しない。
  * いまの 1 時間が終わるのを待たない: 量は増える一方なので、途中でしきい値を超えたらすぐ出す。
  * しきい値の作り方と限界(時間帯を見ない、など)は HistoryConfig / BaselineConfig と docs/detect.md。
"""

from __future__ import annotations

from netsentinel.core.models import Alert, Severity, evidence
from netsentinel.detect.base import DetectContext, Detector, Emit, confidence_for
from netsentinel.detect.config import BaselineConfig
from netsentinel.detect.history import FlowUpdate
from netsentinel.detect.volume import human_bytes


class BaselineDetector(Detector):
    name = "baseline"
    key_by_dst = False
    wants_history = True

    def __init__(self, cfg: BaselineConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s

    def on_history(self, update: FlowUpdate) -> None:
        h = self.ctx.history
        if h is None or h.baseline is None:
            return
        lim = h.baseline.limits(update.host, update.ts_ns)
        if lim is None or update.out < lim.out_threshold and update.peers < lim.peers_threshold:
            return
        if not h.learned(update.host, update.ts_ns):
            return
        hour = update.ts_ns // 1_000_000_000 // 3600 * 3600
        if update.out >= lim.out_threshold:
            n, thr = update.out, lim.out_threshold
            self._emit(Alert(
                update.ts_ns, self.name, "traffic_surge", Severity.MEDIUM if n < thr * 3 else Severity.HIGH, update.host, "",
                f"{update.host} の外部への送信量が、この 1 時間で {human_bytes(n)} に達しました(普段の 1 時間は中央値 {human_bytes(lim.median_out)}、"
                f"通信のあった {lim.samples} 時間の記録から。しきい値 {human_bytes(thr)}): バックアップ・更新でなければ、情報の持ち出しの可能性",
                {"bytes_out": n, **evidence(observed=round(n), threshold=round(thr), unit="バイト", window_s=3600, baseline=round(lim.median_out),
                                            features={"median": round(lim.median_out), "mad": round(lim.mad_out), "hours": lim.samples, "hour_start_s": hour})},
                confidence=confidence_for(n, thr)))
        if update.peers >= lim.peers_threshold:
            n, thr = update.peers, lim.peers_threshold
            self._emit(Alert(
                update.ts_ns, self.name, "peer_surge", Severity.MEDIUM if n < thr * 3 else Severity.HIGH, update.host, "",
                f"{update.host} が、この 1 時間で {n} 台の違う外部アドレスと通信しました(普段の 1 時間は中央値 {lim.median_peers:.0f} 台、"
                f"通信のあった {lim.samples} 時間の記録から。しきい値 {thr:.0f} 台)",
                {"peers": n, **evidence(observed=n, threshold=round(thr), unit="台", window_s=3600, baseline=round(lim.median_peers),
                                        features={"median": round(lim.median_peers), "mad": round(lim.mad_peers), "hours": lim.samples, "hour_start_s": hour})},
                confidence=confidence_for(n, thr)))

    def tracked(self) -> int:
        h = self.ctx.history
        return h.baseline.tracked() if h is not None and h.baseline is not None else 0
