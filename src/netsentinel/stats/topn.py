"""上限付きの Top-N 集計。

「どのホスト・どのドメインが多いか」は、キー(アドレス、ドメイン名)の種類を攻撃者が増やせる集計。
素朴に dict で数えると、ランダムな送信元アドレスやランダムなサブドメインを大量に送られてメモリが尽きる。
そこで、メモリを必ず頭打ちにしつつ、**どれだけ誤差があり得るか**を数字で返す。

BoundedCounter(Space-Saving 系の刈り込み方式):
  * 種類が 2×capacity を超えたら、多い方の capacity 個だけ残し、落とした中の最大値を `floor` にする。
  * 落とされた(または一度も見ていない)キーの真の値は、必ず floor 以下。
  * 刈り込み後に現れたキーは floor から数え始め、その floor を error として覚える(真の値 ∈ [count - error, count])。
  * 種類が 2×capacity 以下のうちは floor = 0、error = 0 で、結果は正確。
WindowedTop: 時間の刻みごとの BoundedCounter を何本か持ち、古いものを捨てて「直近 N 秒」にする。
  窓をまたぐ合計でも「真の値 ≤ count、count - error ≤ 真の値」を保つ(あるバケットに無いキーは、そのバケットの floor を足す)。
"""

from __future__ import annotations

from collections import deque
from collections.abc import Hashable
from typing import Generic, TypeVar

K = TypeVar("K", bound=Hashable)


class BoundedCounter(Generic[K]):
    __slots__ = ("capacity", "_counts", "_errors", "floor", "total", "prunes")

    def __init__(self, capacity: int) -> None:
        if capacity < 1:
            raise ValueError("capacity は 1 以上にしてください")
        self.capacity = capacity
        self._counts: dict[K, int] = {}
        self._errors: dict[K, int] = {}
        self.floor = 0  # 保持していないキーの、真の値の上限
        self.total = 0  # 加えた量の合計(刈り込みの影響を受けない)
        self.prunes = 0

    def __len__(self) -> int:
        return len(self._counts)

    def add(self, key: K, n: int = 1) -> None:
        counts = self._counts
        self.total += n
        if key in counts:
            counts[key] += n
            return
        counts[key] = self.floor + n
        if self.floor:
            self._errors[key] = self.floor
        if len(counts) > 2 * self.capacity:
            self._prune()

    def _prune(self) -> None:
        counts = self._counts
        ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
        dropped = ranked[self.capacity:]
        self.floor = max(self.floor, dropped[0][1])  # 落としたものの最大値(= 保持していないキーの上限)
        self._counts = {k: v for k, v in ranked[:self.capacity]}
        self._errors = {k: e for k, e in self._errors.items() if k in self._counts}
        self.prunes += 1

    def error(self, key: K) -> int:
        return self._errors.get(key, 0)

    def items(self) -> dict[K, int]:
        return self._counts

    def errors(self) -> dict[K, int]:
        return self._errors


class WindowedTop(Generic[K]):
    """直近 `buckets × bucket_s` 秒の Top-N。時間は呼び出し側が渡す(パケット時刻でも、壁時計でもよい)。

    過去の時刻のイベントは、いちばん新しいバケットに加える(失わない。窓のずれは最大でも 1 バケット分)。
    """

    def __init__(self, capacity: int, bucket_s: int, buckets: int) -> None:
        if capacity < 1 or bucket_s < 1 or buckets < 1:
            raise ValueError("capacity / bucket_s / buckets は 1 以上にしてください")
        self._capacity = capacity
        self._bucket_ns = bucket_s * 1_000_000_000
        self._buckets = buckets
        self._ring: deque[tuple[int, BoundedCounter[K]]] = deque()  # (バケット番号, 集計)古い順
        self.current: BoundedCounter[K] | None = None
        self._cur_idx = -1

    def advance(self, ts_ns: int) -> None:
        """時刻を進める(新しいバケットを始め、窓から外れたものを捨てる)。巻き戻しはしない。"""
        idx = ts_ns // self._bucket_ns
        if idx <= self._cur_idx:
            return
        counter: BoundedCounter[K] = BoundedCounter(self._capacity)
        self._ring.append((idx, counter))
        self.current = counter
        self._cur_idx = idx
        oldest_ok = idx - self._buckets + 1
        while self._ring and self._ring[0][0] < oldest_ok:
            self._ring.popleft()

    def add(self, ts_ns: int, key: K, n: int = 1) -> None:
        if ts_ns // self._bucket_ns > self._cur_idx:
            self.advance(ts_ns)
        self.current.add(key, n)  # type: ignore[union-attr]  # advance 済みなので None ではない

    @property
    def total(self) -> int:
        """窓の中に加えた量の合計(刈り込みの影響を受けない)。"""
        return sum(c.total for _, c in self._ring)

    def top(self, n: int) -> list[tuple[K, int, int]]:
        """[(key, count, error)] を count の降順(同数は key の昇順)で最大 n 件。count は真の値の上限。"""
        ring = [c for _, c in self._ring]
        if not ring or n <= 0:
            return []
        keys: set[K] = set()
        for c in ring:
            keys.update(c.items())
        merged: list[tuple[K, int, int]] = []
        for key in keys:
            count = err = 0
            for c in ring:
                v = c.items().get(key)
                if v is None:
                    count += c.floor  # このバケットで見ていない(または刈り込まれた): 真の値は floor 以下
                    err += c.floor
                else:
                    count += v
                    err += c.error(key)
            merged.append((key, count, err))
        merged.sort(key=lambda t: (-t[1], t[0]))  # type: ignore[arg-type,return-value]
        return merged[:n]
