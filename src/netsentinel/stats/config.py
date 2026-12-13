"""統計の設定。値はすべてメモリの上限に直結する(攻撃者が増やせるものは、必ず上限を持つ)。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class StatsConfig:
    keep_seconds: int = 600  # 1 秒バケットを保持する秒数(これより古いものは 1 分バケットにまとめる)
    keep_minutes: int = 1440  # 1 分バケットを保持する分数(24 時間)
    top_capacity: int = 512  # 上位集計が「正確に」覚える種類数の目安(内部で 2 倍まで持ち、超えたら刈り込む)
    top_bucket_s: int = 10  # 上位集計の窓の刻み
    top_buckets: int = 6  # 窓の本数(top_bucket_s × top_buckets が集計の窓 = 既定 60 秒)
    loopback_ifindexes: frozenset[int] = frozenset()  # lo の ifindex(IN 側の複製を数えない)

    def __post_init__(self) -> None:
        for name in ("keep_seconds", "keep_minutes", "top_capacity", "top_bucket_s", "top_buckets"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} は 1 以上にしてください")

    @property
    def top_window_s(self) -> int:
        return self.top_bucket_s * self.top_buckets


@dataclass(frozen=True, slots=True)
class HealthConfig:
    window_s: float = 30.0  # 「最近」とみなす長さ。この間の増分で判定する(画面がちらつかない)
    drop_warn_ratio: float = 0.0  # これを超える取りこぼし率で WARN(0 = 1 件でも WARN)
    drop_critical_ratio: float = 0.01  # これ以上の取りこぼし率で CRITICAL(1%)
    flow_table_warn_fraction: float = 0.9  # フロー表がこの割合以上で WARN
    silence_s: float = 30.0  # 取り込み中なのにこの間 1 パケットも来ない → WARN(0 で無効)

    def __post_init__(self) -> None:
        if self.window_s <= 0:
            raise ValueError("window_s は正の値にしてください")
        if not 0 <= self.drop_warn_ratio <= self.drop_critical_ratio <= 1:
            raise ValueError("0 <= drop_warn_ratio <= drop_critical_ratio <= 1 にしてください")
        if not 0 < self.flow_table_warn_fraction <= 1:
            raise ValueError("flow_table_warn_fraction は (0, 1] にしてください")
        if self.silence_s < 0:
            raise ValueError("silence_s は 0 以上にしてください")
