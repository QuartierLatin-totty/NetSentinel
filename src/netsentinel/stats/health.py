"""HealthMonitor: 「監視そのものが信頼できる状態か」を判定する。

セキュリティ監視で一番まずいのは、**見えていないことに気づかない**こと。パケットを取りこぼしている、解析器が
壊れている、部品が止まっている、フロー表が溢れている、といった状態を、数字と理由つきで OK / WARN / CRITICAL にする。

入力は HealthSample(各層の累積カウンタを集めただけの値)。判定は「最近(window_s)の増分」で行うので、
昔の取りこぼしがいつまでも警告を出し続けることも、画面がちらつくこともない。起動からの合計は `total_drops` で別に出す。
時間は呼び出し側が渡す(テストでは仮の時計、本番では time.time_ns())。
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from netsentinel.core.models import HealthIssue, HealthLevel, HealthReport
from netsentinel.stats.config import HealthConfig

_NS = 1_000_000_000


@dataclass(frozen=True, slots=True)
class HealthSample:
    """各層の累積カウンタ(起動からの値)。使わないものは 0 のままでよい。"""

    frames_received: int = 0  # core に届いたフレーム(PipelineStats.frames_in)
    kernel_drops: int = 0  # ① カーネルでの取りこぼし
    agent_drops: int = 0  # ② agent での取りこぼし
    queue_drops: int = 0  # ③ core 内キューでの取りこぼし
    lost_batches: int = 0  # 届かなかったバッチ(フレーム数は不明)
    component_errors: int = 0  # sink / consumer / exporter が出した例外の累計
    disabled_components: tuple[str, ...] = ()  # 失敗が続いて外された部品
    internal_errors: int = 0  # 解析器自身の不具合(本来は 0)
    flows_active: int = 0
    flows_max: int = 0  # 0 = フロー表を使っていない
    flows_evicted: int = 0  # 満杯で追い出されたフロー(累計)
    late_dropped: int = 0  # 統計が時計の遅れで数えられなかったパケット(累計)
    capture_alive: bool = True  # 取り込みが生きている(agent が落ちたら False)
    reconnects: int = 0  # agent との再接続の累計
    storage_enabled: bool = False  # DB への保存を使っている
    storage_down: bool = False  # 保存が失敗していて、再試行を待っている
    storage_lost: int = 0  # 保存されずに失われた行の累計(キュー溢れ・拒否・終了時)
    storage_low_disk_mb: int | None = None  # DB を置いたディスクの空きが少ないときの、残り MB。足りていれば None
    storage_over_limit: bool = False  # 古いデータを消しても、容量の上限に収まらない
    blind_inputs: int = 0  # 検知器が、キャプチャの切り詰め(snaplen)で読めなかった入力の累計
    tls_truncated: int = 0  # キャプチャ(snaplen)で切れていて読み切れなかった TLS の ClientHello の累計
    tls_missed: int = 0  # 分割の続きが来ない・上限超過などで読み切れなかった TLS の ClientHello の累計

    @property
    def total_drops(self) -> int:
        return self.kernel_drops + self.agent_drops + self.queue_drops


class HealthMonitor:
    def __init__(self, config: HealthConfig | None = None) -> None:
        self._cfg = config or HealthConfig()
        self._window_ns = int(self._cfg.window_s * _NS)
        self._history: deque[tuple[int, HealthSample]] = deque()
        self._last_frames = 0
        self._last_change_ns = 0

    def evaluate(self, sample: HealthSample, now_ns: int) -> HealthReport:
        cfg = self._cfg
        hist = self._history
        if not hist:
            self._last_change_ns = now_ns
            self._last_frames = sample.frames_received
        elif sample.frames_received != self._last_frames:
            self._last_frames = sample.frames_received
            self._last_change_ns = now_ns
        hist.append((now_ns, sample))
        # 窓より古いものを捨てる。ただし、基準にする 1 件(窓の外で最も新しいもの)は残す
        while len(hist) >= 2 and hist[1][0] <= now_ns - self._window_ns:
            hist.popleft()
        base = hist[0][1]  # 最初の評価では自分自身 = 増分 0(agent が長く動いていても、昔の累計で警告しない)

        d_drops = sample.total_drops - base.total_drops
        d_frames = sample.frames_received - base.frames_received
        d_lost = sample.lost_batches - base.lost_batches
        d_errors = sample.component_errors - base.component_errors
        d_evicted = sample.flows_evicted - base.flows_evicted
        d_late = sample.late_dropped - base.late_dropped
        d_reconnects = sample.reconnects - base.reconnects
        d_storage_lost = sample.storage_lost - base.storage_lost
        d_blind = sample.blind_inputs - base.blind_inputs
        d_tls_cut = sample.tls_truncated - base.tls_truncated
        d_tls_missed = sample.tls_missed - base.tls_missed
        ratio = d_drops / (d_drops + d_frames) if d_drops + d_frames > 0 else 0.0

        issues: list[HealthIssue] = []
        W, C = HealthLevel.WARN, HealthLevel.CRITICAL
        if not sample.capture_alive:
            issues.append(HealthIssue(C, "capture_down", "パケットを取り込めていません(agent に接続できていないか、停止した可能性)"))
        if d_reconnects > 0:
            issues.append(HealthIssue(W, "agent_reconnected", (
                f"直近 {cfg.window_s:g} 秒に agent へ {d_reconnects} 回再接続しました。切れていた間の通信は見えていません")))
        if d_drops > 0 and ratio > cfg.drop_warn_ratio:
            level = C if ratio >= cfg.drop_critical_ratio else W
            issues.append(HealthIssue(level, "drops", (
                f"直近 {cfg.window_s:g} 秒に {d_drops} 件のパケットを取りこぼしました({ratio:.2%})。"
                f"その間の通信は一部見えていません")))
        if d_lost > 0:
            issues.append(HealthIssue(C, "lost_batches", f"直近 {cfg.window_s:g} 秒に agent からのバッチが {d_lost} 個届いていません"))
        if sample.internal_errors:
            issues.append(HealthIssue(C, "internal_errors", f"解析器の内部エラーが {sample.internal_errors} 件あります(不具合です)"))
        if sample.disabled_components:
            issues.append(HealthIssue(C, "disabled", "失敗が続いて停止された部品があります: " + ", ".join(sample.disabled_components)))
        if d_errors > 0:
            issues.append(HealthIssue(W, "component_errors", f"直近 {cfg.window_s:g} 秒に、部品が {d_errors} 回の例外を出しました"))
        if sample.flows_max > 0 and sample.flows_active >= sample.flows_max * cfg.flow_table_warn_fraction:
            issues.append(HealthIssue(W, "flow_table_full", f"フロー表が上限に近づいています({sample.flows_active}/{sample.flows_max})"))
        if d_evicted > 0:
            issues.append(HealthIssue(W, "flow_evictions", f"直近 {cfg.window_s:g} 秒に {d_evicted} 件のフローを追い出しました(大量の接続、または攻撃の可能性)"))
        if d_late > 0:
            issues.append(HealthIssue(W, "late_packets", f"直近 {cfg.window_s:g} 秒に、時計が大きく戻ったパケットを {d_late} 件数えられませんでした"))
        if sample.storage_enabled and sample.storage_down:
            issues.append(HealthIssue(W, "storage_down", "DB に保存できていません(再試行中)。画面の統計は影響を受けませんが、記録が溜まり続けると失われます"))
        if d_storage_lost > 0:
            issues.append(HealthIssue(W, "storage_lost", f"直近 {cfg.window_s:g} 秒に、{d_storage_lost} 件の記録を DB に保存できず失いました"))
        if sample.storage_enabled and sample.storage_low_disk_mb is not None:
            issues.append(HealthIssue(W, "storage_low_disk", (
                f"DB を置いたディスクの空きが少なくなっています(残り {sample.storage_low_disk_mb} MB)。空きが無くなると記録できません")))
        if sample.storage_enabled and sample.storage_over_limit:
            issues.append(HealthIssue(W, "storage_over_limit", (
                "古いデータを消しても、DB が容量の上限に収まりません([storage.retention] max_size_mb を大きくしてください)")))
        if d_blind > 0:
            issues.append(HealthIssue(W, "truncated_input", (
                f"直近 {cfg.window_s:g} 秒に、キャプチャで切れていて読めなかった DNS が {d_blind} 件あります。"
                f"その分の検知が漏れています(snaplen を 2048 にしてください)")))
        if d_tls_cut > 0:
            issues.append(HealthIssue(W, "tls_truncated", (
                f"直近 {cfg.window_s:g} 秒に、キャプチャで切れていて読み切れなかった TLS の ClientHello が {d_tls_cut} 件あります。"
                f"その分の TLS の情報が欠けています(snaplen を 2048 にしてください)")))
        if d_tls_missed > 0:
            issues.append(HealthIssue(W, "tls_missed", (
                f"直近 {cfg.window_s:g} 秒に、TLS の ClientHello を {d_tls_missed} 件読み切れませんでした"
                f"(分割の続きが来ない・大きすぎる・同時に待つ数の上限超え。取りこぼし、または大量の偽の接続の可能性)")))
        if (cfg.silence_s > 0 and sample.capture_alive
                and now_ns - self._last_change_ns >= int(cfg.silence_s * _NS)):
            issues.append(HealthIssue(W, "silent", f"{cfg.silence_s:g} 秒以上、1 パケットも届いていません(取り込みの設定を確認)"))

        level = max((i.level for i in issues), default=HealthLevel.OK)
        return HealthReport(level=level, issues=tuple(issues), recent_drops=d_drops, recent_frames=d_frames,
                            drop_ratio=ratio, total_drops=sample.total_drops)
