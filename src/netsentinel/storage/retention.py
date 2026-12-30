"""保存期間(retention)の削除。

* 削除は **小さなバッチ** で行い、バッチの間に休む(1 回の巨大な DELETE で、書き込みを長く止めない)。
* 古いものから消す。基準は、フローは end_ns、分の通信量は分の開始、イベント・アラートは時刻。
* 日数 0 は「消さない」。
* run は、フロー・イベント・アラートのどれも残っていない、終了済みのものだけを消す(実行中の run は決して消さない)。
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from netsentinel.core.errors import StorageError
from netsentinel.core.interfaces import Repository
from netsentinel.storage.capacity import (
    CapacityPolicy,
    CapacityResult,
    enforce_capacity,
)

log = logging.getLogger(__name__)
_NS = 1_000_000_000
_DAY_NS = 86_400 * _NS


@dataclass(frozen=True, slots=True)
class RetentionPolicy:
    flows_days: float = 30
    traffic_days: float = 365
    events_days: float = 180  # 日数。0 = 消さない(小数可)
    alerts_days: float = 90  # アラートには、LAN のほかの人の通信先が含まれうるので、長くは持たない
    response_days: float = 365  # 対応の記録と監査(監査は長めに残す)
    history_days: float = 30  # 「初めて」の記録と、ホストごとの 1 時間の要約(Step 18)

    def __post_init__(self) -> None:
        for name in ("flows_days", "traffic_days", "events_days", "alerts_days", "response_days", "history_days"):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} は 0 以上")


@dataclass(frozen=True, slots=True)
class PurgeResult:
    flows: int = 0
    traffic: int = 0
    events: int = 0
    alerts: int = 0
    response: int = 0
    history: int = 0
    runs: int = 0
    batches: int = 0
    complete: bool = True  # False: 止める指示で途中までにした

    @property
    def total(self) -> int:
        return self.flows + self.traffic + self.events + self.alerts + self.response + self.history + self.runs


def cutoffs(policy: RetentionPolicy, now_ns: int) -> dict[str, int | None]:
    """種類ごとの cutoff(これより古いものを消す)。None は消さない。"""
    def cut(days: float) -> int | None:
        return None if days == 0 else now_ns - int(days * _DAY_NS)

    out: dict[str, int | None] = {"flows": cut(policy.flows_days), "events": cut(policy.events_days), "traffic": cut(policy.traffic_days),
                                  "alerts": cut(policy.alerts_days),
                                  "response": cut(policy.response_days), "history": cut(policy.history_days)}
    # run は、フローとイベントの「遅い方」の期限(どちらかが無期限なら消さない)。アラートが残っている run は、DB 側が消さない(順序: runs は最後)
    out["runs"] = None if policy.flows_days == 0 or policy.events_days == 0 else cut(max(policy.flows_days, policy.events_days))
    return out


def purge(
    repo: Repository,
    policy: RetentionPolicy,
    now_ns: int,
    *,
    batch: int = 5000,
    should_stop: Callable[[], bool] = lambda: False,
    pause: Callable[[], None] = lambda: None,
    max_batches: int | None = None,
) -> PurgeResult:
    """期限を過ぎたものを、バッチごとに消す。StorageError はそのまま送出する(それまでの削除は有効)。"""
    if batch < 1:
        raise ValueError("batch は 1 以上")
    counts = {"flows": 0, "traffic": 0, "events": 0, "alerts": 0, "response": 0, "history": 0, "runs": 0}
    batches = 0
    complete = True
    for kind, cutoff in cutoffs(policy, now_ns).items():
        if cutoff is None:
            continue
        while True:
            if should_stop() or (max_batches is not None and batches >= max_batches):
                complete = False
                break
            n = repo.purge_batch(kind, cutoff, batch)
            batches += 1
            counts[kind] += n
            if n < batch:
                break
            pause()
        if not complete:
            break
    return PurgeResult(counts["flows"], counts["traffic"], counts["events"], counts["alerts"], counts["response"], counts["history"], counts["runs"], batches, complete)


class Purger:
    """起動時と、一定間隔ごとに purge する(別スレッド)。失敗してもスレッドは続け、次の周期に再試行する。
    capacity を渡すと、容量の上限とディスクの空きも、より短い間隔(capacity_interval_s)で調べる。"""

    def __init__(self, repo: Repository, policy: RetentionPolicy, *, interval_s: float = 3600.0, batch: int = 5000,
                 pause_s: float = 0.05, first_delay_s: float = 30.0, clock_ns: Callable[[], int] = time.time_ns, start: bool = True,
                 capacity: CapacityPolicy | None = None, capacity_interval_s: float = 30.0) -> None:
        if interval_s <= 0 or batch < 1 or pause_s < 0 or first_delay_s < 0 or capacity_interval_s <= 0:
            raise ValueError("Purger の設定が不正です")
        self._repo, self._policy, self._interval, self._batch, self._pause = repo, policy, interval_s, batch, pause_s
        self._first_delay, self._clock_ns = first_delay_s, clock_ns
        self._capacity, self._capacity_interval = capacity, capacity_interval_s
        self.capacity_status: CapacityResult | None = None  # 最後に調べた結果(健全性・画面が読む)
        self.capacity_deleted = 0
        self._stop = threading.Event()
        self.last_result: PurgeResult | None = None
        self.last_error = ""
        self.runs = self.failures = 0
        self.total_deleted = 0
        self._thread: threading.Thread | None = None
        if start:
            self._thread = threading.Thread(target=self._loop, name="storage-purger", daemon=True)
            self._thread.start()

    def run_once(self) -> PurgeResult | None:
        try:
            result = purge(self._repo, self._policy, self._clock_ns(), batch=self._batch, should_stop=self._stop.is_set,
                           pause=lambda: self._stop.wait(self._pause))
        except StorageError as exc:
            self.failures += 1
            self.last_error = str(exc)
            log.warning("保存期間の削除に失敗しました(次の周期に再試行): %s", exc)
            return None
        self.runs += 1
        self.last_error = ""
        self.last_result = result
        self.total_deleted += result.total
        if result.total:
            log.info("保存期間を過ぎたデータを削除しました: フロー %d / 通信量 %d 分 / イベント %d / アラート %d / 対応 %d / 履歴 %d / run %d", result.flows, result.traffic, result.events, result.alerts, result.response, result.history, result.runs)
        return result

    def _rest(self) -> None:
        self._stop.wait(self._pause)

    @property
    def policy(self) -> RetentionPolicy:
        return self._policy

    def check_capacity(self) -> CapacityResult | None:
        if self._capacity is None:
            return None
        try:
            result = enforce_capacity(self._repo, self._capacity, batch=self._batch, should_stop=self._stop.is_set, pause=self._rest)
        except StorageError as exc:
            self.failures += 1
            self.last_error = str(exc)
            log.warning("容量の確認に失敗しました(次の周期に再試行): %s", exc)
            return None
        previous, self.capacity_status = self.capacity_status, result
        if result.deleted:
            n = sum(result.deleted.values())
            self.capacity_deleted += n
            log.warning("容量の上限(%d MB)に近づいたので、古いデータを %d 件削除しました: %s", result.max_bytes >> 20, n,
                        " / ".join(f"{k} {v}" for k, v in result.deleted.items()))
        # 状態が変わったときだけ知らせる(30 秒ごとに同じ警告を出さない)
        if result.over_limit and not (previous and previous.over_limit):
            log.error("古いデータを消しても、容量の上限に収まりません。[storage.retention] max_size_mb を大きくしてください")
        if result.low_disk and not (previous and previous.low_disk):
            log.warning("DB を置いたディスクの空きが少なくなっています(残り %d MB)", (result.free_disk_bytes or 0) >> 20)
        if result.needs_compact and not (previous and previous.needs_compact):
            log.warning("DB が確保している大きさが上限を超えています(中身は上限内)。SQLite は、サービスを止めて "
                        "`netsentinel db compact` で小さくできます")
        return result

    def _loop(self) -> None:
        if self._stop.wait(self._first_delay):
            return
        next_purge = time.monotonic()
        while True:
            if time.monotonic() >= next_purge:
                self.run_once()
                next_purge = time.monotonic() + self._interval
            self.check_capacity()
            wait = max(next_purge - time.monotonic(), 0.0)
            if self._capacity is not None:
                wait = min(wait, self._capacity_interval)
            if self._stop.wait(wait):
                return

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=10)
