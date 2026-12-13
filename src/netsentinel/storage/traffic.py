"""分ごとの通信量を、DB に保存する(TrafficStats → StorageWriter)。

* 保存するのは「終わって、さらに grace_s 秒たった分」。遅れて届いたパケットがその分に入る余地を残すため
  (grace を過ぎてから届いたものは DB には入らない。画面のメモリ上の統計には入る)。
* 保存は 1 分につき 1 回。終了時に、途中の分も 1 度だけ保存する。DB 側は加算(upsert)なので、再起動をまたぐ同じ分も、
  別々に数えた値の合計として正しくなる。
* 全部 0 の分は保存しない(空白は「通信が無かった」と読める)。
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from netsentinel.core.models import Counters, TrafficRow

_NS = 1_000_000_000


class MinuteSource(Protocol):
    def minute_counters(self, first_min: int | None = None, last_min: int | None = None) -> list[tuple[int, Counters]]: ...


class TrafficPersister:
    def __init__(self, source: MinuteSource, sink: Callable[[TrafficRow], None], grace_s: float = 120.0) -> None:
        if grace_s < 0:
            raise ValueError("grace_s は 0 以上")
        self._source, self._sink, self._grace = source, sink, grace_s
        self._next_min: int | None = None  # これより小さい分は、保存した(または保存しないと決めた)
        self.saved_minutes = 0

    def _emit(self, first: int | None, last: int | None) -> int:
        n = 0
        for start_s, counters in self._source.minute_counters(first, last):
            if self._next_min is not None and start_s // 60 < self._next_min:
                continue
            if any(counters):
                self._sink(TrafficRow(start_s, counters))
                n += 1
        return n

    def tick(self, now_ns: int) -> int:
        """時間が進んだ: 保存してよくなった分を保存する。保存した分数を返す。"""
        due = int(now_ns // _NS - self._grace) // 60  # この番号より小さい分が、終わってから grace_s たった分
        if self._next_min is not None and due <= self._next_min:
            return 0  # 新しい分は、まだ無い(毎秒呼ばれても軽い)
        n = self._emit(self._next_min, due)
        self._next_min = due
        self.saved_minutes += n
        return n

    def finish(self) -> int:
        """終了時: まだ保存していない分(途中の分を含む)をすべて保存する。"""
        n = self._emit(self._next_min, None)
        self._next_min = 2**62  # 以後は何も保存しない
        self.saved_minutes += n
        return n
