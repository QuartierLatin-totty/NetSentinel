"""接続の失敗の急増と、総当たりの兆候の検知。

rejected(集計から): 内部ホスト 1 台が、直近 window_s 秒ほどのあいだに RST を min_fails 個以上受け取り、かつ外向きの接続試行(SYN)の
    min_fail_ratio 以上だった。閉じたポートへ繰り返し接続している(探索・不具合・壊れたクライアント)。
repeated_short(フローから): 同じ相手の同じポート(SSH・RDP・SMB など)への、短くて応答のあった TCP 接続が、repeat_window_s 秒に
    min_repeats 回以上。パスワードの総当たりの兆候。認証の成否は暗号化されていて分からないので、「疑い」にとどめる。
    送る側・受ける側のどちらの向きでも見える(フローの client = 接続を始めた側を送信元とする)。
"""

from __future__ import annotations

import math
from collections import OrderedDict, deque
from collections.abc import Collection

from netsentinel.core.models import Alert, FlowRecord, Severity, evidence
from netsentinel.core.models.packet import PROTO_TCP
from netsentinel.detect.aggregate import FeatureAggregator
from netsentinel.detect.base import NS, DetectContext, Detector, Emit, confidence_for
from netsentinel.detect.config import ConnFailConfig
from netsentinel.detect.netset import ip_text


class ConnFailDetector(Detector):
    name = "conn_fail"
    key_by_dst = True
    wants_features = True
    wants_flows = True

    def __init__(self, cfg: ConnFailConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self._ports = frozenset(cfg.repeat_ports)
        self._repeats: OrderedDict[tuple[bytes, bytes, int], deque[int]] = OrderedDict()  # (client, server, port) → 終了時刻(古い順)
        self._window_ns = int(cfg.repeat_window_s * NS)

    # ------------------------------------------------------------ 集計(拒否された接続)
    def on_features(self, features: FeatureAggregator, hosts: Collection[bytes], now_ns: int) -> None:
        cfg = self.cfg
        slots = max(1, math.ceil(cfg.window_s / features.cfg.slot_s))
        for host in hosts:
            ub = features.upper_bounds(host)
            if ub is None or ub[1] < cfg.min_fails:
                continue
            f = features.features(host, last_slots=slots, distinct=False)  # 種類の数は使わない
            if f is None or f.fails < cfg.min_fails or f.attempts < 1:
                continue
            ratio = f.fails / f.attempts
            if ratio < cfg.min_fail_ratio:
                continue
            self._emit(Alert(
                now_ns, self.name, "rejected", Severity.MEDIUM if f.fails < cfg.min_fails * 3 else Severity.HIGH, ip_text(host), "",
                f"{ip_text(host)} が、約 {f.window_s} 秒に接続を {f.attempts} 回試み、{f.fails} 回(拒否: RST)失敗しました: 閉じたポートへの繰り返し・探索の可能性",
                {"fails": f.fails, "attempts": f.attempts, "window_s": f.window_s, "threshold": cfg.min_fails,
                 **evidence(observed=f.fails, threshold=cfg.min_fails, unit="回", window_s=f.window_s,
                            features={"attempts": f.attempts, "fail_ratio": round(ratio, 2), "min_fail_ratio": cfg.min_fail_ratio})},
                confidence=confidence_for(f.fails, cfg.min_fails)))

    # ------------------------------------------------------------ フロー(同じポートへの短い接続の多発)
    def on_flow(self, record: FlowRecord) -> None:
        cfg = self.cfg
        if record.proto != PROTO_TCP or record.server_port not in self._ports or not record.answered:
            return
        if record.duration_s > cfg.max_short_s:
            return
        key = (record.client_addr, record.server_addr, record.server_port)
        q = self._repeats.get(key)
        if q is None:
            if len(self._repeats) >= cfg.max_keys:
                self._repeats.popitem(last=False)
            q = self._repeats[key] = deque()
        else:
            self._repeats.move_to_end(key)
        end = record.end_ns
        q.append(end)
        cutoff = end - self._window_ns
        while q and q[0] < cutoff:
            q.popleft()
        while len(q) > cfg.min_repeats * 4:  # 数え続ける必要は無い(上限)
            q.popleft()
        n = len(q)
        if n < cfg.min_repeats:
            return
        port = record.server_port
        self._emit(Alert(
            end, self.name, "repeated_short", Severity.MEDIUM if n < cfg.min_repeats * 3 else Severity.HIGH, ip_text(record.client_addr),
            ip_text(record.server_addr),
            f"{ip_text(record.client_addr)} が、{ip_text(record.server_addr)} のポート {port} へ、{cfg.max_short_s:g} 秒以内に終わる接続を "
            f"{cfg.repeat_window_s:g} 秒に {n} 回以上繰り返しました: パスワードの総当たりの疑い(認証の成否は分かりません)",
            {"connections": n, "port": port, "window_s": cfg.repeat_window_s, "threshold": cfg.min_repeats,
             **evidence(observed=n, threshold=cfg.min_repeats, unit="回", window_s=cfg.repeat_window_s,
                        features={"port": port, "max_short_s": cfg.max_short_s})},
            confidence=confidence_for(n, cfg.min_repeats), subject=f"{port}/tcp"))

    def tracked(self) -> int:
        return len(self._repeats)
