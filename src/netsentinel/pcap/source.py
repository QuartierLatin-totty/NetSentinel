"""pcap ファイルを FrameSource として読む: 保存済みの通信を、ライブと同じ形(バッチ)で流し込む。

IpcFrameSource と同じ Protocol を満たすので、下流(パイプライン、Step 6 以降の解析)は、
ライブかファイルかを知らずに動く。= オフライン解析・回帰テスト・再現が、同じコードでできる。

  speed=None  できるだけ速く読む(既定。解析の一括処理向け)
  speed=1.0   記録時刻どおりの速さで再生する(2.0 なら2倍速)。タイムスタンプの差で待つ
  frame_filter  `RawFrame -> bool`。False のフレームは捨てる(`bpf.FrameFilter` を渡せば BPF 式が使える)

入力が尽きたら SourceExhausted(最後のバッチを返した次の recv_batch で)。
"""

from __future__ import annotations

import dataclasses
import os
import time
from collections.abc import Callable
from types import TracebackType
from typing import BinaryIO

from netsentinel.core.errors import PcapError, SourceExhausted
from netsentinel.core.models import FrameBatch, FrameSourceStats, RawFrame
from netsentinel.pcap.reader import PcapReader


class PcapFileSource:
    def __init__(
        self,
        path: str | os.PathLike[str] | BinaryIO,
        *,
        batch_max_frames: int = 256,
        batch_max_bytes: int = 64 * 1024,
        speed: float | None = None,
        frame_filter: Callable[[RawFrame], bool] | None = None,
        iface: str = "",
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if batch_max_frames < 1 or batch_max_bytes < 1:
            raise ValueError("バッチの上限は 1 以上にしてください")
        if speed is not None and speed <= 0:
            raise ValueError("speed は正の数か None にしてください")
        self._reader = PcapReader(path)
        self._frames = iter(self._reader)
        self._max_frames, self._max_bytes = batch_max_frames, batch_max_bytes
        self._speed = speed
        self._filter = frame_filter
        self._iface = iface
        self._clock, self._sleep = clock, sleep
        self._seq = 0
        self._batches = 0
        self._frame_count = 0
        self._peeked: RawFrame | None = None  # 速度制御で「まだ早い」と見送ったフレーム
        self._exhausted = False
        self._anchor: tuple[float, int] | None = None  # (再生開始の時計, 最初のフレームの ts_ns)
        self.filtered_out = 0  # frame_filter で捨てた数
        self._closed = False

    # ---- 情報 ----
    @property
    def reader(self) -> PcapReader:
        """元の PcapReader(format / truncated / skipped などを見るため)。"""
        return self._reader

    # ---- FrameSource ----
    def recv_batch(self, timeout: float | None = None) -> FrameBatch | None:
        if self._closed:
            raise PcapError("閉じた PcapFileSource からは読めません")
        first = self._next_frame()
        if first is None:
            raise SourceExhausted("pcap ファイルを最後まで読みました")
        if self._speed is not None:
            wait = self._due(first) - self._clock()
            if wait > 0:
                if timeout is not None and wait > timeout:
                    self._peeked = first  # まだ出す時刻でない: 待ち時間を使い切って「来なかった」を返す
                    self._sleep(max(timeout, 0.0))
                    return None
                self._sleep(wait)
        frames = [first]
        size = len(first.data)
        while len(frames) < self._max_frames and size < self._max_bytes:
            nxt = self._next_frame()
            if nxt is None:
                break
            if self._speed is not None and self._due(nxt) > self._clock():
                self._peeked = nxt
                break
            frames.append(nxt)
            size += len(nxt.data)
        self._seq += 1
        self._batches += 1
        self._frame_count += len(frames)
        return FrameBatch(batch_seq=self._seq, kernel_drops=0, agent_drops=0, frames=tuple(frames))

    def stats(self) -> FrameSourceStats:
        return FrameSourceStats(batches=self._batches, frames=self._frame_count)

    def close(self) -> None:
        self._closed = True
        self._reader.close()

    def __enter__(self) -> PcapFileSource:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()

    # ---- 内部 ----
    def _next_frame(self) -> RawFrame | None:
        if self._peeked is not None:
            frame, self._peeked = self._peeked, None
            return frame
        while not self._exhausted:
            try:
                frame = next(self._frames)
            except StopIteration:
                self._exhausted = True
                return None
            if self._filter is not None and not self._filter(frame):
                self.filtered_out += 1
                continue
            if self._iface and not frame.iface:
                frame = dataclasses.replace(frame, iface=self._iface)
            return frame
        return None

    def _due(self, frame: RawFrame) -> float:
        """このフレームを出すべき時計の値(最初のフレームからの記録時刻の差 ÷ speed)。"""
        assert self._speed is not None
        if self._anchor is None:
            self._anchor = (self._clock(), frame.ts_ns)
        start, first_ts = self._anchor
        return start + (frame.ts_ns - first_ts) / 1e9 / self._speed
