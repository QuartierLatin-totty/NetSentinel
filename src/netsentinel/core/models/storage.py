"""保存(DB)の入出力の型。保存先の実装(メモリ / SQLite / PostgreSQL)に依らない共通の形。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from netsentinel.core.models.stats import Counters


@dataclass(frozen=True, slots=True)
class RunInfo:
    """core の 1 回の起動(run)。フロー・イベントはどの run のものかを覚える。"""

    run_id: int
    started_ns: int
    ended_ns: int | None  # None: 実行中(または異常終了のまま)
    end_reason: str  # "" 実行中 / "stopped" / "source_error" / "unclean" など
    iface: str
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class HealthEvent:
    """健全性の変化の記録(新しい問題・レベルの変化・回復)。毎秒ではなく、変化したときだけ。"""

    ts_ns: int
    level: int  # HealthLevel の値(0 OK / 1 WARN / 2 CRITICAL)
    code: str
    message: str
    run_id: int = 0  # 保存時に決まる(0 = 未設定)


@dataclass(frozen=True, slots=True)
class TrafficRow:
    """1 分ぶんの通信量。start_s は分の開始(UNIX 秒、60 の倍数)。"""

    start_s: int
    counters: Counters


@dataclass(frozen=True, slots=True)
class FlowQuery:
    """フローの検索条件。None は「指定なし」。新しいもの(end_ns の降順)から limit 件。"""

    since_ns: int | None = None  # end_ns >= since_ns
    until_ns: int | None = None  # end_ns < until_ns
    addr: str | None = None  # client または server の IP アドレス(文字列)
    port: int | None = None  # client または server のポート
    proto: int | None = None
    run_id: int | None = None
    limit: int = 100

    def __post_init__(self) -> None:
        if not 1 <= self.limit <= 10_000:
            raise ValueError("limit は 1〜10000")
        if self.port is not None and not 0 <= self.port <= 65535:
            raise ValueError("port は 0〜65535")
        if self.proto is not None and not 0 <= self.proto <= 255:
            raise ValueError("proto は 0〜255")


PURGE_KINDS = ("flows", "traffic", "events", "alerts", "response", "runs")


@dataclass(frozen=True, slots=True)
class StorageCounts:
    runs: int = 0
    flows: int = 0
    traffic_minutes: int = 0
    events: int = 0
    schema_version: int = 0
    alerts: int = 0
    actions: int = 0  # 対応(Step 14)の件数
