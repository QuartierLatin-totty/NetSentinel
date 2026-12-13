"""スナップショットの配り場。

Service が 1 秒ごと(tick)に作る MonitorView を `publish` するだけで、API 側は view() を呼ばない(解析スレッドの lock を
クライアントの数だけ取り合わない)。JSON にするのは、読む人(REST / WebSocket)が最初に来たときに 1 回だけ(誰も見ていなければ 0 回)。
遅いクライアントのために古いものをためこまない: 受け取れるのは常に「最新の 1 つ」。
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

log = logging.getLogger("netsentinel.api")


def dumps(obj: Any) -> bytes:
    """API の JSON。ASCII だけにする(パケット由来の文字列の制御文字・双方向制御文字を、必ず \\uXXXX にエスケープする)。NaN / Infinity は出さない。"""
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


class SnapshotHub:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._cond = threading.Condition()
        self._clock = clock
        self._seq = 0
        self._factory: Callable[[], dict[str, Any]] | None = None
        self._published_at = 0.0
        self._built: tuple[int, dict[str, Any], bytes] | None = None
        self._closed = False

    def publish(self, factory: Callable[[], dict[str, Any]]) -> int:
        """新しいスナップショットを出す。factory は、読む人が来たときに呼ばれる(重い変換を、誰も見ていないときにしないため)。"""
        with self._cond:
            self._seq += 1
            self._factory, self._published_at = factory, self._clock()
            self._cond.notify_all()
            return self._seq

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    @property
    def seq(self) -> int:
        with self._cond:
            return self._seq

    def age_s(self) -> float | None:
        with self._cond:
            return None if self._factory is None else self._clock() - self._published_at

    def _build_locked(self) -> tuple[int, dict[str, Any], bytes] | None:
        if self._factory is None:
            return None
        if self._built is None or self._built[0] != self._seq:
            try:
                data = self._factory()
                message = {"type": "snapshot", "seq": self._seq, "data": data}
                self._built = (self._seq, data, dumps(message))
            except Exception:  # noqa: BLE001 - 変換の失敗で API 全体を止めない(前のものを返す)
                log.exception("スナップショットの変換に失敗しました")
        return self._built

    def latest(self) -> tuple[int, dict[str, Any], bytes] | None:
        """(連番, 辞書, 送信用の JSON)。まだ何も出ていなければ None。"""
        with self._cond:
            return self._build_locked()

    def wait_newer(self, seq: int, timeout: float) -> tuple[int, bytes] | None:
        """seq より新しいものが出るまで(最大 timeout 秒)待って、(連番, JSON)を返す。時間切れ・閉じたときは None。"""
        deadline = self._clock() + timeout
        with self._cond:
            while not self._closed and self._seq <= seq:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    return None
                self._cond.wait(remaining)
            if self._closed:
                return None
            built = self._build_locked()
            return None if built is None or built[0] <= seq else (built[0], built[2])
