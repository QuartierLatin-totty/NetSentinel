"""StorageWriter: 解析の処理を絶対に止めない、非同期の DB 書き込み。

FlowTable は、フローが終わるたびに `on_flow()` を **パケットの処理の途中で** 呼ぶ。そこで DB に書いて待つと、
DB が遅い(または落ちた)だけで、パケットの取りこぼしが始まる。そこで:

  * `on_flow` / `add_traffic` / `add_event` は、ロックを取ってキューに積むだけ(待たない・失敗しない)。
  * 別スレッドが、バッチにまとめて Repository に書く(`flush_interval_s` ごと、または `batch_size` 件たまったら)。
  * キューは **上限つき**。DB が止まって溢れたら、捨てて数える(メモリを無限に使わない。数は stats / 健全性に出る)。
    ただし `overflow="block"`(pcap の取り込み用)では、捨てずに書き込みが追いつくのを待つ(`block_timeout_s` を超えたら捨てて数える)。
  * 書き込みが「待てば直る失敗」(接続断・ロック)なら、同じバッチを残して、間隔を倍々に伸ばして再試行する(上限あり)。
    「直らない失敗」(1 行だけ不正など)なら、バッチを二分割して原因の行だけを捨て、残りは保存する。
  * 終了時は、期限(timeout)まで書き切ろうとし、書けなかった分は `lost_on_close` に数える。

フロー・分の通信量・イベント・アラート・履歴(「初めて」の記録・1 時間の要約。Step 18)は、別々のキュー(通信量・イベント・アラートは少なく、価値が高いので、フローの洪水に押し出されない)。
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from netsentinel.core.errors import StorageError
from netsentinel.core.interfaces import Repository
from netsentinel.core.models import Alert, FlowRecord, HealthEvent, HostHourRow, SeenRow, TlsRow, TrafficRow

log = logging.getLogger(__name__)

KINDS = ("flows", "traffic", "events", "alerts", "seen", "hours", "tls")
AUX_QUEUE_MAX = 10_000  # 通信量・イベントのキューの上限(どちらも低頻度)
HISTORY_QUEUE_MAX = 50_000  # 「初めて」の記録のキュー(起動直後に、新しい相手が一度にたくさん出るので大きめ)


@dataclass(frozen=True, slots=True)
class WriterStats:
    queued: int = 0
    written_flows: int = 0
    written_traffic: int = 0
    written_events: int = 0
    written_alerts: int = 0
    written_history: int = 0  # 「初めて」の記録と 1 時間の要約
    dropped_flows: int = 0  # キューが満杯で捨てた
    dropped_traffic: int = 0
    dropped_events: int = 0
    dropped_alerts: int = 0
    dropped_history: int = 0
    rejected: int = 0  # DB が受け付けなかった(直らない失敗)ために捨てた行
    errors: int = 0  # 失敗した書き込みの回数
    down: bool = False  # 直近の書き込みが「待てば直る失敗」で、再試行を待っている
    last_error: str = ""
    lost_on_close: int = 0

    @property
    def dropped(self) -> int:
        return self.dropped_flows + self.dropped_traffic + self.dropped_events + self.dropped_alerts + self.dropped_history

    @property
    def lost(self) -> int:
        """どの理由でも、保存されずに失われた行の合計。"""
        return self.dropped + self.rejected + self.lost_on_close


class StorageWriter:
    """FlowExporter(on_flow / close)。さらに add_traffic / add_event を持つ。"""

    exporter_name = "StorageWriter"

    def __init__(
        self,
        repo: Repository,
        run_id: int | None,
        *,
        prepare: Callable[[], int] | None = None,
        flush_interval_s: float = 2.0,
        batch_size: int = 500,
        queue_max: int = 50_000,
        backoff_initial_s: float = 1.0,
        backoff_max_s: float = 60.0,
        overflow: str = "drop",
        block_timeout_s: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        start: bool = True,
    ) -> None:
        if overflow not in ("drop", "block") or block_timeout_s <= 0:
            raise ValueError("overflow は 'drop' か 'block'、block_timeout_s は正の数")
        if run_id is None and prepare is None:
            raise ValueError("run_id が未定(None)のときは、run_id を作る prepare が必要です")
        if flush_interval_s <= 0 or batch_size < 1 or queue_max < 1 or backoff_initial_s <= 0 or backoff_max_s < backoff_initial_s:
            raise ValueError("StorageWriter の設定が不正です")
        self._repo, self._run_id, self._prepare = repo, run_id, prepare
        self._overflow, self._block_timeout = overflow, block_timeout_s
        self._flush_s, self._batch, self._backoff0, self._backoff_max = flush_interval_s, batch_size, backoff_initial_s, backoff_max_s
        self._clock = clock
        self._limits = {"flows": queue_max, "traffic": AUX_QUEUE_MAX, "events": AUX_QUEUE_MAX, "alerts": AUX_QUEUE_MAX, "seen": HISTORY_QUEUE_MAX, "hours": AUX_QUEUE_MAX, "tls": HISTORY_QUEUE_MAX}
        self._q: dict[str, deque[Any]] = {k: deque() for k in KINDS}
        self._written = dict.fromkeys(KINDS, 0)
        self._dropped = dict.fromkeys(KINDS, 0)
        self._rejected = self._errors = self._lost_on_close = 0
        self._down = False
        self._last_error = ""
        self._backoff = backoff_initial_s
        self._next_try = 0.0
        self._last_flush = clock()
        self._closed = False
        self._cond = threading.Condition()
        self._write_lock = threading.Lock()  # pump は同時に 1 つだけ
        self._thread: threading.Thread | None = None
        if start:
            self._thread = threading.Thread(target=self._loop, name="storage-writer", daemon=True)
            self._thread.start()

    # ------------------------------------------------------------ 取り込み側(待たない・失敗しない)
    def on_flow(self, record: FlowRecord) -> None:
        self._put("flows", record)

    def add_traffic(self, row: TrafficRow) -> None:
        self._put("traffic", row)

    def add_event(self, event: HealthEvent) -> None:
        self._put("events", event)

    def add_alert(self, alert: Alert) -> None:
        self._put("alerts", alert)

    def add_seen(self, row: SeenRow) -> None:
        self._put("seen", row)

    def add_hour(self, row: HostHourRow) -> None:
        self._put("hours", row)

    def add_tls(self, row: TlsRow) -> None:
        self._put("tls", row)

    def _put(self, kind: str, item: Any) -> None:
        with self._cond:
            q = self._q[kind]
            if len(q) >= self._limits[kind] and self._overflow == "block" and self._thread is not None:
                self._wait_for_room(kind)  # 取り込み(pcap)用: 捨てずに、書き込みが追いつくのを待つ
            if self._closed or len(q) >= self._limits[kind]:
                self._dropped[kind] += 1
                return
            q.append(item)
            if len(q) >= self._batch:
                self._cond.notify()

    def _wait_for_room(self, kind: str) -> None:
        """(ロックを持って呼ぶ)キューに空きができるまで待つ。DB が止まっているときに永久に固まらないよう、期限つき(超えたら捨てて数える)。"""
        q = self._q[kind]
        deadline = time.monotonic() + self._block_timeout
        while len(q) >= self._limits[kind] and not self._closed:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            self._cond.notify_all()  # 書き込みスレッドを起こす
            self._cond.wait(min(remaining, 0.05))

    # ------------------------------------------------------------ 参照
    @property
    def run_id(self) -> int | None:
        """この書き込みが属する run(DB が起動時に落ちていて、まだ決まっていなければ None)。"""
        return self._run_id

    def stats(self) -> WriterStats:
        with self._cond:
            return WriterStats(
                queued=sum(len(q) for q in self._q.values()), written_flows=self._written["flows"],
                written_traffic=self._written["traffic"], written_events=self._written["events"], written_alerts=self._written["alerts"],
                written_history=self._written["seen"] + self._written["hours"] + self._written["tls"],
                dropped_flows=self._dropped["flows"], dropped_traffic=self._dropped["traffic"], dropped_events=self._dropped["events"], dropped_alerts=self._dropped["alerts"], dropped_history=self._dropped["seen"] + self._dropped["hours"] + self._dropped["tls"],
                rejected=self._rejected, errors=self._errors, down=self._down, last_error=self._last_error,
                lost_on_close=self._lost_on_close)

    # ------------------------------------------------------------ 書き込み
    def _due(self, now: float) -> bool:
        queued = sum(len(q) for q in self._q.values())
        if queued == 0:
            return False
        if self._down:  # 失敗中: 再試行の時刻(next_try)になっていれば、すぐ試す(flush_interval には縛られない)
            return True
        return len(self._q["flows"]) >= self._batch or now - self._last_flush >= self._flush_s

    def pump(self, now: float | None = None, *, force: bool = False) -> int:
        """1 回ぶんの書き込みを試みる(スレッドから呼ばれる。テストでは直接呼べる)。書いた行数を返す。

        force: 時間・件数の条件を見ずに書く(終了時)。ただし、再試行の待ち(backoff)は force でも守る必要はない。
        """
        with self._write_lock:
            now = self._clock() if now is None else now
            with self._cond:
                if not force and (now < self._next_try or not self._due(now)):
                    return 0
                taken = {k: [self._q[k].popleft() for _ in range(min(self._batch, len(self._q[k])))] for k in KINDS}
                self._cond.notify_all()  # 空きができた(待っている取り込み側を起こす)
            self._last_flush = now
            with self._cond:
                written_before = sum(self._written.values())
            failed: Exception | None = self._ensure_run() if any(taken.values()) else None
            for kind in KINDS:
                items = taken[kind]
                if not items:
                    continue
                if failed is not None:  # 前の種類が「待てば直る失敗」だった: 今回は試さず、全部戻す
                    left, exc = items, None
                else:
                    left, exc = self._write(kind, items)
                if left:
                    self._requeue(kind, left)
                if exc is not None:
                    failed = exc
            with self._cond:
                written = sum(self._written.values()) - written_before  # 実際に保存できた行(捨てた行は含めない)
                if failed is not None:
                    if not self._down:
                        log.warning("DB への書き込みに失敗しました(再試行します): %s", failed)
                    self._down = True
                    self._next_try = now + self._backoff
                    self._backoff = min(self._backoff * 2, self._backoff_max)
                elif written or any(taken.values()):
                    if self._down:
                        log.info("DB への書き込みが回復しました")
                    self._down = False
                    self._backoff = self._backoff0
                    self._next_try = 0.0
            return written

    def _ensure_run(self) -> Exception | None:
        """run_id が未定なら、prepare() で決める(DB が起動時に落ちていた場合の、あとからの初期化)。失敗は「待てば直る」として扱う。"""
        if self._run_id is not None:
            return None
        try:
            self._run_id = self._prepare()  # type: ignore[misc]
        except StorageError as exc:
            with self._cond:
                self._errors += 1
                self._last_error = str(exc)
            return exc
        return None

    def _requeue(self, kind: str, items: list[Any]) -> None:
        """書けなかった分を、キューの先頭に元の順序で戻す。上限を超える分は、戻す側(古い方)を捨てて数える。"""
        with self._cond:
            q = self._q[kind]
            room = max(self._limits[kind] - len(q), 0)
            if len(items) > room:
                self._dropped[kind] += len(items) - room
                items = items[:room]
            q.extendleft(reversed(items))

    def _call(self, kind: str, items: list[Any]) -> None:
        if kind == "flows":
            self._repo.insert_flows(self._run_id, items)  # type: ignore[arg-type]
        elif kind == "traffic":
            self._repo.add_traffic(items)
        elif kind == "events":
            self._repo.insert_events(self._run_id, items)  # type: ignore[arg-type]
        elif kind == "seen":
            self._repo.upsert_seen(items)
        elif kind == "hours":
            self._repo.upsert_host_hours(items)
        elif kind == "tls":
            self._repo.upsert_tls(items)
        else:
            self._repo.insert_alerts(self._run_id, items)  # type: ignore[arg-type]

    def _write(self, kind: str, items: list[Any]) -> tuple[list[Any], Exception | None]:
        """items を書く。書けなかった分(待てば直る失敗のとき)と、その例外を返す。直らない失敗は、原因の行だけを捨てる。"""
        try:
            self._call(kind, items)
        except StorageError as exc:
            with self._cond:
                self._errors += 1
                self._last_error = str(exc)
            if exc.retryable:
                return items, exc
            if len(items) == 1:
                with self._cond:
                    self._rejected += 1
                log.error("DB が %s の 1 行を受け付けませんでした(捨てます): %s", kind, exc)
                return [], None
            mid = len(items) // 2  # 二分割して、不正な行を絞り込む
            left, e1 = self._write(kind, items[:mid])
            if e1 is not None:
                return left + items[mid:], e1
            return self._write(kind, items[mid:])
        except Exception as exc:  # noqa: BLE001 - Repository が StorageError 以外を出した: 想定外だが、止めない
            with self._cond:
                self._errors += 1
                self._last_error = f"{type(exc).__name__}: {exc}"
                self._rejected += len(items)
            log.error("Repository が想定外の例外を出しました(%d 行を捨てます): %s", len(items), exc)
            return [], None
        with self._cond:
            self._written[kind] += len(items)
        return [], None

    # ------------------------------------------------------------ スレッド・終了
    def _loop(self) -> None:
        while True:
            with self._cond:
                if self._closed:
                    return
                self._cond.wait(timeout=min(self._flush_s, 0.25))
                if self._closed:
                    return
            try:
                self.pump()
            except Exception:  # noqa: BLE001 - 書き込みスレッドは、何があっても死なない
                log.exception("StorageWriter の内部エラー")

    def flush(self, timeout_s: float = 5.0) -> bool:
        """キューが空になるまで書く(期限つき)。空になれば True。"""
        deadline = time.monotonic() + timeout_s
        while True:
            self.pump(force=True)
            with self._cond:
                if not any(self._q.values()):
                    return True
                failing = self._down
            if time.monotonic() >= deadline:
                return False
            if failing:  # 失敗している間だけ待つ(進んでいる間は、待たずに次のバッチを書く)
                time.sleep(0.05)

    def close(self, timeout_s: float = 10.0) -> None:
        """書き切って止める。期限までに書けなかった行は lost_on_close に数える(何度呼んでも安全)。"""
        with self._cond:
            if self._closed:
                return
        ok = self.flush(timeout_s)  # 先に書き切る(スレッドと pump は _write_lock で直列化される)
        with self._cond:
            self._closed = True
            if not ok:
                lost = sum(len(q) for q in self._q.values())
                self._lost_on_close += lost
                for q in self._q.values():
                    q.clear()
                log.error("終了までに書き切れず、%d 行を失いました", lost)
            self._cond.notify_all()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=5)
