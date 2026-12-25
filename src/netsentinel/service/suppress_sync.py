"""誤検知の規則(Step 22)を、DB から検知エンジンへ反映する(別スレッド)。

規則は、人が CLI(`netsentinel suppress`)で DB に書く。動いているサービスは、一定間隔(既定 30 秒)で DB を読み、
**いま有効な規則だけ**を、エンジンに丸ごと差し替える。つまり、規則を足す・終わらせる・期限が来る、のどれも、最大でこの間隔のうちに効く。

* DB が読めないとき: **直前に読めた規則のまま**続ける(読めないせいで、アラートが急に増えたり、規則が消えたりしない)。次の周期に再試行する。
* 反映は、出さない方向にしか働かない(規則が増えても、遮断が増えることはない)。
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Sequence

from netsentinel.core.errors import StorageError
from netsentinel.core.interfaces import Repository
from netsentinel.core.models import MAX_SUPPRESSIONS, Suppression

log = logging.getLogger(__name__)


class SuppressionSync:
    def __init__(self, repo: Repository, apply: Callable[[Sequence[Suppression]], None], *, interval_s: float = 30.0,
                 clock_ns: Callable[[], int] = time.time_ns, start: bool = True) -> None:
        if interval_s <= 0:
            raise ValueError("interval_s は正の数")
        self._repo, self._apply, self._interval, self._clock_ns = repo, apply, interval_s, clock_ns
        self._stop = threading.Event()
        self.syncs = self.failures = 0
        self.last_error = ""
        self.rules: tuple[Suppression, ...] = ()
        self._thread: threading.Thread | None = None
        self.sync_once()  # 取り込みを始める前に、いまの規則を効かせる
        if start:
            self._thread = threading.Thread(target=self._loop, name="suppression-sync", daemon=True)
            self._thread.start()

    def sync_once(self) -> bool:
        try:
            rules = tuple(self._repo.query_suppressions(self._clock_ns(), limit=MAX_SUPPRESSIONS))
        except StorageError as exc:
            self.failures += 1
            if not self.last_error:
                log.warning("誤検知の規則を読めませんでした(直前の規則のまま続けます): %s", exc)
            self.last_error = str(exc)
            return False
        if self.last_error:
            log.info("誤検知の規則を、また読めるようになりました")
        self.last_error = ""
        self.syncs += 1
        if rules != self.rules:
            self.rules = rules
            self._apply(rules)
            log.info("誤検知の規則を反映しました: 有効 %d 件", len(rules))
        return True

    def _loop(self) -> None:
        while not self._stop.wait(self._interval):
            self.sync_once()

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
