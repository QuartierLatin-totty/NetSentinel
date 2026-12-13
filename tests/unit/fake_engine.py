"""IPC テスト用の偽キャプチャエンジン(特権不要・決定的)。CaptureEngine Protocol を満たす。"""

from __future__ import annotations

import struct
import threading
import time
from collections import deque
from collections.abc import Iterable

from netsentinel.core.errors import CaptureError
from netsentinel.core.models import CaptureStats, Direction, LinkType, RawFrame


def make_frames(count: int, *, size: int = 100, ifindex: int = 1, start: int = 0) -> list[RawFrame]:
    """先頭4バイトに連番を入れたフレーム。順序と中身の破損を検査できる。"""
    frames = []
    for i in range(start, start + count):
        data = struct.pack("!I", i) + bytes([i % 251]) * (size - 4)
        frames.append(RawFrame(
            ts_ns=1_700_000_000_000_000_000 + i, data=data, wire_len=size + 10, cap_len=size,
            ifindex=ifindex, link_type=LinkType.ETHERNET,
            direction=Direction.IN if i % 2 == 0 else Direction.OUT,
        ))
    return frames


def frame_index(frame: RawFrame) -> int:
    return struct.unpack("!I", frame.data[:4])[0]


class FakeEngine:
    """用意したフレームを待たずに次々返し(burst)、尽きたら None を返す。

    infinite=True なら、連番のフレームを止めどなく作り続ける(切断・停止のテスト用)。
    """

    def __init__(self, frames: Iterable[RawFrame] = (), *, infinite: bool = False,
                 kernel_drops: int = 0, fail_after: int | None = None) -> None:
        self._frames = deque(frames)
        self._infinite = infinite
        self._next_index = 0
        self.kernel_drops = kernel_drops
        self._fail_after = fail_after  # この数のフレームを返したあと CaptureError を出す
        self._handed_out = 0
        self.opened = False
        self.closed = False
        self.exhausted = threading.Event()  # 用意したフレームを出し切った

    def open(self) -> None:
        self.opened = True

    def close(self) -> None:
        self.closed = True

    def recv(self, timeout: float | None = None) -> RawFrame | None:
        if not self.opened or self.closed:
            raise CaptureError("open されていません")
        if self._fail_after is not None and self._handed_out >= self._fail_after:
            raise CaptureError("偽エンジンの故障")
        if self._frames:
            self._handed_out += 1
            return self._frames.popleft()
        if self._infinite:
            self._handed_out += 1
            frame = make_frames(1, start=self._next_index)[0]
            self._next_index += 1
            time.sleep(0.0005)  # CPU を食い潰さない程度に間を置く
            return frame
        self.exhausted.set()
        time.sleep(min(timeout if timeout is not None else 0.01, 0.01))
        return None

    def stats(self) -> CaptureStats:
        return CaptureStats(frames_delivered=self._handed_out, kernel_seen=self._handed_out + self.kernel_drops,
                            kernel_drops=self.kernel_drops)
