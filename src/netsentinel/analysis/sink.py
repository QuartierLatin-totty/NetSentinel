"""AnalysisSink: パイプラインの FrameSink として、フレームを要約し、後段(PacketConsumer)に配る。

    Pipeline ─▶ AnalysisSink ─▶ [Flow 管理] [統計] [検知] …(PacketConsumer)

Flow / Statistics / Detection は、生のバイト列やパーサを知らず、PacketSummary だけを見る。
消費者が例外を出しても、他の消費者と解析は止めない(数えて続行し、連続して失敗するものは外す)。
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass, field

from netsentinel.analysis.summarizer import summarize
from netsentinel.core.interfaces import PacketConsumer
from netsentinel.core.models import FrameBatch
from netsentinel.core.models.packet import (
    F_FRAGMENT,
    F_INTERNAL_ERROR,
    F_MALFORMED,
    F_TRUNCATED,
    F_UNKNOWN_L3,
)

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AnalysisStats:
    batches: int = 0
    packets: int = 0
    bytes: int = 0  # wire_len の合計
    truncated: int = 0
    malformed: int = 0
    fragments: int = 0
    unknown_l3: int = 0
    internal_errors: int = 0  # 0 以外なら、解析器の不具合(本来は起きない)
    consumer_errors: dict[str, int] = field(default_factory=dict)
    disabled_consumers: tuple[str, ...] = ()


class _ConsumerState:
    def __init__(self, consumer: PacketConsumer, name: str) -> None:
        self.consumer, self.name = consumer, name
        self.errors = 0
        self.consecutive = 0
        self.disabled = False


class AnalysisSink:
    def __init__(self, consumers: Sequence[PacketConsumer], *, max_consumer_errors: int = 5) -> None:
        if max_consumer_errors < 1:
            raise ValueError("max_consumer_errors は 1 以上")
        names: dict[str, int] = {}
        self._consumers: list[_ConsumerState] = []
        for consumer in consumers:
            base = getattr(consumer, "consumer_name", None) or type(consumer).__name__
            names[base] = names.get(base, 0) + 1
            self._consumers.append(_ConsumerState(consumer, base if names[base] == 1 else f"{base}#{names[base]}"))
        self._max_errors = max_consumer_errors
        self._batches = self._packets = self._bytes = 0
        self._truncated = self._malformed = self._fragments = self._unknown = self._internal = 0
        self._closed = False

    # ---- FrameSink ----
    def handle(self, batch: FrameBatch) -> None:
        frames = batch.frames
        if not frames:
            return
        summaries = [summarize(f) for f in frames]
        self._batches += 1
        self._packets += len(summaries)
        for s in summaries:
            self._bytes += s.wire_len
            fl = s.flags
            if fl:
                if fl & F_TRUNCATED:
                    self._truncated += 1
                if fl & F_MALFORMED:
                    self._malformed += 1
                if fl & F_FRAGMENT:
                    self._fragments += 1
                if fl & F_UNKNOWN_L3:
                    self._unknown += 1
                if fl & F_INTERNAL_ERROR:
                    self._internal += 1
        for state in self._consumers:
            if state.disabled:
                continue
            try:
                state.consumer.on_packets(frames, summaries)
            except Exception as exc:  # noqa: BLE001 - 消費者の失敗で、解析と他の消費者を止めない
                state.errors += 1
                state.consecutive += 1
                if state.errors == 1 or state.consecutive == self._max_errors:
                    log.error("consumer %s が失敗しました(%d 回目): %s", state.name, state.errors, exc)
                if state.consecutive >= self._max_errors:
                    state.disabled = True
                    log.error("consumer %s を、連続 %d 回の失敗のため外しました", state.name, state.consecutive)
            else:
                state.consecutive = 0

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for state in self._consumers:
            try:
                state.consumer.close()
            except Exception as exc:  # noqa: BLE001
                state.errors += 1
                log.error("consumer %s の close に失敗しました: %s", state.name, exc)

    def stats(self) -> AnalysisStats:
        return AnalysisStats(
            batches=self._batches, packets=self._packets, bytes=self._bytes, truncated=self._truncated,
            malformed=self._malformed, fragments=self._fragments, unknown_l3=self._unknown,
            internal_errors=self._internal,
            consumer_errors={s.name: s.errors for s in self._consumers if s.errors},
            disabled_consumers=tuple(s.name for s in self._consumers if s.disabled))
