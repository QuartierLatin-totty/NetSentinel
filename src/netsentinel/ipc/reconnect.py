"""ReconnectingFrameSource: agent が落ちても、戻ったら自動でつなぎ直して取り込みを再開する FrameSource。

agent は特権プロセスで、更新・再起動・クラッシュで止まりうる。core(分析・保存)まで巻き込んで止まると、
その間の通信が全部見えなくなる。そこで、切れたら指数的に間隔を伸ばしながら再接続し、同じ設定(iface / snaplen / フィルタ)
でキャプチャを開始し直す。

  * 切れている間は recv_batch が(待ってから)None を返すだけで、Pipeline は動き続ける(分析・保存・表示も続く)。
  * 切れている間のフレームは取りようがないので、`reconnects` と `connected` で「見えていなかった区間があった」ことを残す
    (健全性の判定が使う)。取りこぼしの累計(カーネル / agent / 欠けたバッチ)は、再接続をまたいで積み上がる。
  * 設定の誤り(許可されていない IF、不正なフィルタ、権限なし)は再接続しても直らないので、すぐに例外にして終える
    (systemd が再起動し、ログに理由が残る)。IF が一時的に無い・agent が忙しい、は再試行する。
  * give_up_after_s を超えてつながらなければ、IpcError で終える(0 = あきらめない)。
"""

from __future__ import annotations

import logging
import random
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from netsentinel.core.errors import AgentError, IpcError
from netsentinel.core.models import FrameBatch, FrameSourceStats
from netsentinel.ipc.control import ErrorCode

log = logging.getLogger(__name__)

# 再接続しても直らない拒否。これを受けたら、待たずに終える
FATAL_CODES = frozenset({ErrorCode.NOT_ALLOWED, ErrorCode.INVALID_FILTER, ErrorCode.PERMISSION_DENIED,
                         ErrorCode.BAD_REQUEST, ErrorCode.UNKNOWN_COMMAND})


@dataclass(frozen=True, slots=True)
class ReconnectPolicy:
    initial_s: float = 0.5
    max_s: float = 30.0
    factor: float = 2.0
    give_up_after_s: float = 0.0  # 0 = あきらめない
    jitter: float = 0.1  # ±10%(多数の core が同時に再接続して agent を叩く、を避ける)

    def __post_init__(self) -> None:
        if not 0 < self.initial_s <= self.max_s or self.factor < 1 or self.give_up_after_s < 0 or not 0 <= self.jitter < 1:
            raise ValueError("ReconnectPolicy の値が不正です")

    def delay(self, attempt: int, rng: random.Random | None = None) -> float:
        """attempt 回目(0 始まり)の失敗のあとに待つ秒数。"""
        base = min(self.max_s, self.initial_s * self.factor ** min(attempt, 60))
        if rng is None or self.jitter == 0:
            return base
        return min(self.max_s, base * (1 + self.jitter * (2 * rng.random() - 1)))


class _Inner(Protocol):
    def connect(self) -> None: ...
    def start(self, iface: str, *, snaplen: int | None = None, bpf_filter: str | None = None) -> Any: ...
    def stop(self) -> Any: ...
    def recv_batch(self, timeout: float | None = None) -> FrameBatch | None: ...
    def stats(self) -> FrameSourceStats: ...
    def close(self) -> None: ...


class ReconnectingFrameSource:
    def __init__(self, factory: Callable[[], _Inner], iface: str, *, snaplen: int | None = None,
                 bpf_filter: str | None = None, policy: ReconnectPolicy | None = None,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 rng: random.Random | None = None,
                 listener: Callable[[str, dict[str, Any]], None] | None = None) -> None:
        self._factory, self._iface, self._snaplen, self._filter = factory, iface, snaplen, bpf_filter
        self._policy = policy or ReconnectPolicy()
        self._clock, self._sleep, self._rng = clock, sleep, rng
        self._listener = listener
        self._lock = threading.Lock()
        self._inner: _Inner | None = None
        self._stopping = False
        self._closed = False
        self._ever_connected = False
        self._attempts = 0  # 連続した失敗の数
        self._next_attempt = 0.0
        self._down_since: float | None = None
        self._downtime_s = 0.0
        self._reconnects = 0
        # 切れた接続の統計(再接続をまたいで積み上げる)
        self._base = dict(batches=0, frames=0, kernel_drops=0, agent_drops=0, lost_batches=0, seq_resets=0)
        self.last_error = ""

    # ------------------------------------------------------------ 接続
    @property
    def connected(self) -> bool:
        return self._inner is not None

    @property
    def downtime_s(self) -> float:
        """agent につながっていなかった時間の合計(いま切れていればその分も含む)。"""
        extra = self._clock() - self._down_since if self._down_since is not None else 0.0
        return self._downtime_s + extra

    def connect(self) -> bool:
        """最初の接続を試みる。つながらなくても例外にしない(agent より先に起動しても、待てばよい)。設定の誤りだけ例外。"""
        self._down_since = self._clock()
        self._attempt()
        return self.connected

    def _emit(self, event: str, **fields: Any) -> None:
        if self._listener is not None:
            try:
                self._listener(event, fields)
            except Exception:  # noqa: BLE001 - 通知先の不具合で、取り込みを止めない
                log.exception("listener が失敗しました: %s", event)

    def _attempt(self) -> None:
        new = self._factory()
        try:
            new.connect()
            new.start(self._iface, snaplen=self._snaplen, bpf_filter=self._filter)
        except AgentError as exc:
            self._discard(new)
            if exc.code in FATAL_CODES:
                raise  # 設定の誤り。待っても直らない
            self._failed(exc)
            return
        except (IpcError, OSError) as exc:
            self._discard(new)
            self._failed(exc)
            return
        with self._lock:
            if self._stopping or self._closed:  # 接続している間に停止が要求された
                self._discard(new, stop=True)
                return
            self._inner = new
        now = self._clock()
        if self._down_since is not None:
            self._downtime_s += now - self._down_since
        was_reconnect = self._ever_connected
        self._down_since = None
        self._attempts = 0
        self._ever_connected = True
        if was_reconnect:
            self._reconnects += 1
            log.warning("agent に再接続しました(iface=%s、%d 回目)。切れていた間の通信は見えていません", self._iface, self._reconnects)
            self._emit("reconnected", reconnects=self._reconnects, downtime_s=self._downtime_s)
        else:
            log.info("agent に接続しました(iface=%s)", self._iface)
            self._emit("connected")

    def _failed(self, exc: BaseException) -> None:
        self.last_error = str(exc)
        now = self._clock()
        if self._down_since is None:
            self._down_since = now
        if self._policy.give_up_after_s and now - self._down_since >= self._policy.give_up_after_s:
            raise IpcError(f"agent に {self._policy.give_up_after_s:g} 秒以上つながりません: {exc}") from exc
        delay = self._policy.delay(self._attempts, self._rng)
        if self._attempts == 0 or self._attempts % 10 == 0:  # 毎回出すとログが埋まる
            log.warning("agent につながりません(%s)。%.1f 秒後に再試行します(試行 %d 回目)", exc, delay, self._attempts + 1)
        self._attempts += 1
        self._next_attempt = now + delay

    @staticmethod
    def _discard(inner: _Inner, *, stop: bool = False) -> None:
        if stop:
            try:
                inner.stop()
            except Exception:  # noqa: BLE001
                pass
        try:
            inner.close()
        except Exception:  # noqa: BLE001
            pass

    def _lost(self, exc: BaseException) -> None:
        """つながっていた agent と切れた。統計を積み上げ、再接続を予約する。"""
        with self._lock:
            inner, self._inner = self._inner, None
        if inner is None:
            return
        st = inner.stats()
        for k in self._base:
            self._base[k] += getattr(st, k)
        self._discard(inner)
        self.last_error = str(exc)
        now = self._clock()
        self._down_since = now
        self._attempts = 0
        self._next_attempt = now  # すぐ 1 回試す(agent の再起動なら、すぐ戻っているかもしれない)
        if not (self._stopping or self._closed):
            log.warning("agent との接続が切れました: %s", exc)
            self._emit("disconnected", error=str(exc))

    # ------------------------------------------------------------ FrameSource
    def recv_batch(self, timeout: float | None = None) -> FrameBatch | None:
        inner = self._inner
        if inner is not None:
            try:
                return inner.recv_batch(timeout)
            except IpcError as exc:
                if self._stopping:
                    raise  # 停止中の切断は、そのまま Pipeline に伝える(最終バッチの扱いは従来どおり)
                self._lost(exc)
                return None
        if self._closed:
            raise IpcError("閉じられています")
        if self._stopping:  # 停止中は再接続しない。待って None を返し、Pipeline に終了を判断させる
            self._sleep(0.05 if timeout is None else min(timeout, 0.05))
            return None
        wait = self._next_attempt - self._clock()
        if wait > 0:  # 次の試行まで待つ(timeout を超えては待たない: Pipeline が停止要求を確認できるように)
            self._sleep(wait if timeout is None else min(wait, timeout))
            return None
        self._attempt()
        return None

    def stats(self) -> FrameSourceStats:
        cur = self._inner
        st = cur.stats() if cur is not None else FrameSourceStats()
        b = self._base
        return FrameSourceStats(
            batches=b["batches"] + st.batches, frames=b["frames"] + st.frames,
            kernel_drops=b["kernel_drops"] + st.kernel_drops, agent_drops=b["agent_drops"] + st.agent_drops,
            lost_batches=b["lost_batches"] + st.lost_batches, seq_resets=b["seq_resets"] + st.seq_resets,
            reconnects=self._reconnects, connected=cur is not None)

    def stop(self) -> Any:
        """キャプチャを止める(Pipeline の stopper)。切れていれば何もしない。"""
        self._stopping = True
        with self._lock:
            inner = self._inner
        if inner is None:
            return None
        try:
            return inner.stop()
        except IpcError as exc:  # agent がすでに落ちている。止めたい目的は達している
            log.warning("停止要求を agent に送れませんでした: %s", exc)
            return None

    def close(self) -> None:
        self._closed = True
        with self._lock:
            inner, self._inner = self._inner, None
        if inner is not None:
            self._discard(inner)
