"""FrameSource → (キュー) → FrameSink 群 を結ぶパイプライン。

    reader スレッド: source.recv_batch() で読み、キューに入れる(読むのを止めない)
    呼び出しスレッド: キューから取り出し、sink に順に渡す

なぜキューを挟むか: sink(ディスク書き込み・解析)が一瞬遅れても、source を読む側が止まると agent との
間のソケットが詰まり、agent 側で取りこぼしが増える。読む側は常に動き続け、溢れた分は「③ core 内キューの
溢れ」として数える(設計 v0.2 の 2.3)。

overflow の方針
    "drop"  キューが満杯なら、そのバッチを捨てて数える(ライブ向け。通信を止めない)
    "block" 満杯なら空くまで待つ(pcap ファイルの変換向け。1つも失わない)

失敗の扱い
    * sink が例外を出したら、数えて続行する。連続 max_sink_errors 回失敗した sink は外す(ディスクフルなどで
      毎バッチ失敗し続けて、ログと CPU を食うのを防ぐ)。他の sink には影響しない。
    * source が異常終了(IpcError など)したら、キューに残った分を sink に渡し切ってから、その例外を再送出する。
    * source が SourceExhausted なら正常終了。

不変条件(テストで検証): 終了後、 frames_in == frames_out + frames_dropped。
"""

from __future__ import annotations

import logging
import queue
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from netsentinel.core.errors import SourceExhausted
from netsentinel.core.interfaces import FrameSink, FrameSource
from netsentinel.core.models import FrameBatch, FrameSourceStats

log = logging.getLogger(__name__)

_END = object()  # キューの終端(reader → 消費側への「もう来ない」)


@dataclass(frozen=True, slots=True)
class PipelineStats:
    """パイプラインの累積統計。

    frames_in      reader が source から受け取ったフレーム数
    frames_out     sink に渡す処理に入ったフレーム数(sink が失敗しても数える。失敗は sink_errors に出る)
    frames_dropped ③ キュー溢れで捨てたフレーム数(overflow="drop" のときだけ増える)
    source         source 自身の統計(カーネル・agent での取りこぼしを含む)
    """

    batches_in: int = 0
    frames_in: int = 0
    batches_out: int = 0
    frames_out: int = 0
    batches_dropped: int = 0
    frames_dropped: int = 0
    queue_depth: int = 0
    sink_errors: dict[str, int] = field(default_factory=dict)
    disabled_sinks: tuple[str, ...] = ()
    source: FrameSourceStats = field(default_factory=FrameSourceStats)
    end_reason: str = ""  # 実行中は ""。"exhausted" | "stopped" | "source_error"

    @property
    def total_drops(self) -> int:
        """どの段で捨てたかを問わない、取りこぼしの合計(カーネル + agent + core のキュー)。"""
        return self.source.total_drops + self.frames_dropped


class _SinkState:
    def __init__(self, sink: FrameSink, name: str) -> None:
        self.sink, self.name = sink, name
        self.errors = 0
        self.consecutive = 0
        self.disabled = False


class Pipeline:
    def __init__(
        self,
        source: FrameSource,
        sinks: Sequence[FrameSink],
        *,
        queue_batches: int = 256,
        overflow: str = "drop",
        poll_s: float = 0.1,
        max_sink_errors: int = 5,
        stopper: Callable[[], Any] | None = None,
    ) -> None:
        """stopper: 停止時に呼ぶ「source を止める処理」(IpcFrameSource.stop など)。

        IPC の stop は、agent が最後に送るバッチを受け取る相手(= 読み続ける reader)を必要とする。
        そこで停止要求を受けたら、別スレッドで stopper を実行しつつ reader は読み続け、stopper が
        終わって、さらに1回読んで何も来なかったら終了する。結果は `stop_result` に入る。
        """
        if overflow not in ("drop", "block"):
            raise ValueError("overflow は 'drop' か 'block'")
        if queue_batches < 1 or max_sink_errors < 1:
            raise ValueError("queue_batches と max_sink_errors は 1 以上にしてください")
        self._source = source
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=queue_batches)
        self._overflow = overflow
        self._poll_s = poll_s
        self._max_sink_errors = max_sink_errors
        self._stopper = stopper
        self.stop_result: Any = None
        self.stop_error: BaseException | None = None
        names: dict[str, int] = {}
        self._sinks: list[_SinkState] = []
        for sink in sinks:
            base = type(sink).__name__
            names[base] = names.get(base, 0) + 1
            self._sinks.append(_SinkState(sink, base if names[base] == 1 else f"{base}#{names[base]}"))
        self._stop = threading.Event()
        self._ran = False
        # 数える場所を分ける(それぞれ1つのスレッドだけが書く)ので、ロックは要らない
        self._batches_in = self._frames_in = self._batches_dropped = self._frames_dropped = 0
        self._batches_out = self._frames_out = 0
        self._end_reason = ""
        self._source_error: BaseException | None = None

    # ---- 公開 ----
    def stop(self) -> None:
        """停止を要求する(どのスレッドからでも・シグナルハンドラからも呼べる。待たない)。"""
        self._stop.set()

    def stats(self) -> PipelineStats:
        return PipelineStats(
            batches_in=self._batches_in, frames_in=self._frames_in,
            batches_out=self._batches_out, frames_out=self._frames_out,
            batches_dropped=self._batches_dropped, frames_dropped=self._frames_dropped,
            queue_depth=self._queue.qsize(),
            sink_errors={s.name: s.errors for s in self._sinks if s.errors},
            disabled_sinks=tuple(s.name for s in self._sinks if s.disabled),
            source=self._source.stats(), end_reason=self._end_reason,
        )

    def run(self) -> PipelineStats:
        """source が尽きるか stop() されるまで実行する(1回だけ)。終了時に sink を close する。

        source が異常終了した場合は、queue の残りを sink に渡して sink を close した後で、その例外を送出する。
        """
        if self._ran:
            raise RuntimeError("Pipeline.run() は1回しか呼べません")
        self._ran = True
        reader = threading.Thread(target=self._read_loop, name="pipeline-reader", daemon=True)
        reader.start()
        try:
            self._consume_loop()
        finally:
            self._stop.set()  # 消費側が例外で抜けても、reader を止める
            self._drain_until_reader_exits(reader)
            self._close_sinks()
        if self._source_error is not None:
            raise self._source_error
        return self.stats()

    def _drain_until_reader_exits(self, reader: threading.Thread) -> None:
        """reader が終了するまで待つ。消費側が先に抜けた場合に、reader が満杯のキューで詰まらないよう空にし続ける。"""
        while reader.is_alive():
            try:
                self._queue.get(timeout=0.05)
            except queue.Empty:
                pass
        reader.join()

    # ---- reader ----
    def _read_loop(self) -> None:
        stopper_thread: threading.Thread | None = None
        try:
            while True:
                stopping = self._stop.is_set()
                if stopping and self._stopper is None:
                    self._end_reason = "stopped"  # 止める手続きが要らない source は、要求を見たらすぐ終える
                    return
                if stopping and stopper_thread is None:
                    stopper_thread = threading.Thread(target=self._run_stopper, name="pipeline-stopper", daemon=True)
                    stopper_thread.start()
                try:
                    batch = self._source.recv_batch(timeout=self._poll_s)
                except SourceExhausted:
                    self._end_reason = "exhausted"
                    return
                except BaseException as exc:  # noqa: BLE001 - 理由を保存して run() で再送出する
                    self._source_error, self._end_reason = exc, "source_error"
                    return
                if batch is not None:
                    self._enqueue(batch)
                elif stopping and not stopper_thread.is_alive():  # type: ignore[union-attr]
                    self._end_reason = "stopped"  # 停止要求後、stopper が終わり、もう何も来ない
                    return
        finally:
            if stopper_thread is not None:
                stopper_thread.join(timeout=30)
            self._queue.put(_END)  # 消費側は、それまでに積まれた分を処理してから終わる

    def _run_stopper(self) -> None:
        try:
            self.stop_result = self._stopper()  # type: ignore[misc]
        except BaseException as exc:  # noqa: BLE001
            self.stop_error = exc

    def _enqueue(self, batch: FrameBatch) -> None:
        self._batches_in += 1
        self._frames_in += len(batch.frames)
        if self._overflow == "block":
            while True:
                try:
                    self._queue.put(batch, timeout=self._poll_s)
                    return
                except queue.Full:
                    continue  # 消費側が詰まっている間は待つ(消費側が生きている限り、いずれ空く)
        try:
            self._queue.put_nowait(batch)
        except queue.Full:
            self._batches_dropped += 1
            self._frames_dropped += len(batch.frames)

    # ---- 消費 ----
    def _consume_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is _END:
                return
            self._batches_out += 1
            self._frames_out += len(item.frames)
            for state in self._sinks:
                if not state.disabled:
                    self._deliver(state, item)

    def _deliver(self, state: _SinkState, batch: FrameBatch) -> None:
        try:
            state.sink.handle(batch)
        except Exception as exc:  # noqa: BLE001 - sink の失敗で全体を止めない
            state.errors += 1
            state.consecutive += 1
            if state.errors == 1 or state.consecutive == self._max_sink_errors:
                log.error("sink %s が失敗しました(%d 回目): %s", state.name, state.errors, exc)
            if state.consecutive >= self._max_sink_errors:
                state.disabled = True
                log.error("sink %s を、連続 %d 回の失敗のため外しました", state.name, state.consecutive)
        else:
            state.consecutive = 0

    def _close_sinks(self) -> None:
        for state in self._sinks:
            try:
                state.sink.close()
            except Exception as exc:  # noqa: BLE001
                state.errors += 1
                log.error("sink %s の close に失敗しました: %s", state.name, exc)
