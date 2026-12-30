"""容量の上限の方針。DB の種類に依存しない(Repository の `usage` / `purge_batch` / `reclaim_space` だけを使う)。

* データの使用量が上限の 90% を超えたら、80% まで、古いものから消す。
* 消す順番: フロー → 健全性イベント → 分ごとの通信量 → アラート → 「初めて」などの学習記録。前の種類が空になるまで、次には手を付けない。
  対応(遮断)の記録と監査は、容量のためには消さない。
* 消しても収まらなければ `over_limit`。ディスクの空きが `min_free_bytes` を切れば `low_disk`(知らせるだけで、消さない)。
* DB のファイルが縮まない(古い形式で作った SQLite など)ときは `needs_compact`。中身が収まっていれば、それ以上は消さない。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from netsentinel.core.interfaces import Repository

TRIM_ORDER = ("flows", "events", "traffic", "alerts", "history")
_EVERYTHING_NS = 2**62  # purge_batch の cutoff: 「すべて」が対象 = 古いものから順に消える


@dataclass(frozen=True, slots=True)
class CapacityPolicy:
    max_bytes: int = 0  # 0 = 上限なし
    min_free_bytes: int = 0  # 0 = 空き容量を調べない

    def __post_init__(self) -> None:
        if self.max_bytes < 0 or self.min_free_bytes < 0:
            raise ValueError("max_bytes / min_free_bytes は 0 以上")


@dataclass(frozen=True, slots=True)
class CapacityResult:
    used_bytes: int = 0
    allocated_bytes: int = 0
    free_disk_bytes: int | None = None  # 分からない(DB が別のマシンにあるなど)
    max_bytes: int = 0
    deleted: dict[str, int] = field(default_factory=dict)
    over_limit: bool = False
    low_disk: bool = False
    needs_compact: bool = False


def enforce_capacity(
    repo: Repository,
    policy: CapacityPolicy,
    *,
    batch: int = 5000,
    should_stop: Callable[[], bool] = lambda: False,
    pause: Callable[[], None] = lambda: None,
) -> CapacityResult:
    """上限の中に収める。StorageError はそのまま送出する(それまでの削除は有効)。"""
    limit = policy.max_bytes
    usage = repo.usage()
    deleted: dict[str, int] = {}
    if limit and usage.used_bytes > limit * 9 // 10:
        target = limit * 8 // 10
        for kind in TRIM_ORDER:
            while usage.used_bytes > target and not should_stop():
                n = repo.purge_batch(kind, _EVERYTHING_NS, batch)
                if n == 0:
                    break
                deleted[kind] = deleted.get(kind, 0) + n
                usage = repo.usage()
                pause()
    if limit and (deleted or usage.allocated_bytes > limit * 9 // 10):
        repo.reclaim_space()
        usage = repo.usage()
    over = bool(limit) and usage.used_bytes > limit
    free = usage.free_disk_bytes
    return CapacityResult(
        usage.used_bytes, usage.allocated_bytes, free, limit, deleted, over,
        low_disk=bool(policy.min_free_bytes) and free is not None and free < policy.min_free_bytes,
        needs_compact=bool(limit) and not over and usage.allocated_bytes > limit)
