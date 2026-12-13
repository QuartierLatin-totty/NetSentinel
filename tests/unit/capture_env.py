"""キャプチャ系テストの共通ヘルパー(lo での統合テストを、権限がなければ skip する)。"""

from __future__ import annotations

import socket
import sys

import pytest

from netsentinel.capture.engines import AfPacketEngine
from netsentinel.core.errors import CaptureError


def can_capture_on_lo() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        with AfPacketEngine("lo"):
            return True
    except CaptureError:
        return False


requires_capture = pytest.mark.skipif(
    not can_capture_on_lo(), reason="lo の AF_PACKET キャプチャに CAP_NET_RAW(sudo)が必要"
)


def inject_frames(frames: list[bytes], interface: str = "lo") -> None:
    """任意の Ethernet フレームを、パケットソケット経由で interface に送り込む。

    IP スタックには届かなくてよい(不正なパケットは後で捨てられる)。重要なのは、送信時に
    カーネルが各パケットソケットへ「複製を配る」こと。その手前でフィルタが評価される。
    """
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as sock:
        sock.bind((interface, 0))
        for frame in frames:
            sock.send(frame)
