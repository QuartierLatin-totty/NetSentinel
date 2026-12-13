"""AutoEngine: mmap リング(RingEngine)を試し、確保できなければ AfPacketEngine に切り替える。

リングはカーネルのバージョン・メモリの断片化・コンテナの制限などで確保に失敗することがある。
その場合でも監視を止めずに従来のソケット方式で続ける(ただし受信バッファは net.core.rmem_max で
頭打ちなので、取りこぼしやすい旨を警告する)。権限エラー(CAP_NET_RAW なし)は切り替えても
解決しないので、そのまま送出する。
"""

from __future__ import annotations

import logging
from types import TracebackType

from netsentinel.capture.engines.afpacket_engine import AfPacketEngine
from netsentinel.capture.engines.ring_engine import RingEngine
from netsentinel.core.errors import CaptureError, CapturePermissionError
from netsentinel.core.models import CaptureStats, RawFrame

log = logging.getLogger("netsentinel.capture")


class AutoEngine:
    def __init__(self, primary: RingEngine, fallback: AfPacketEngine) -> None:
        self._primary = primary
        self._fallback = fallback
        self._active: RingEngine | AfPacketEngine | None = None

    def open(self) -> None:
        if self._active is not None:
            raise CaptureError("すでに open されています")
        try:
            self._primary.open()
        except CapturePermissionError:
            raise
        except CaptureError as exc:
            log.warning("mmap 受信リングを使えないため、通常のソケット受信に切り替えます: %s。"
                        "この方式は net.core.rmem_max で受信バッファが頭打ちになり、負荷時に取りこぼしやすくなります",
                        exc)
            self._fallback.open()
            self._active = self._fallback
            return
        self._active = self._primary
        log.info("mmap 受信リング(TPACKET_V3, %d KiB)でキャプチャします", self._primary.ring_bytes // 1024)

    @property
    def mode(self) -> str:
        return "ring" if self._active is self._primary else ("socket" if self._active is not None else "closed")

    def _engine(self) -> RingEngine | AfPacketEngine:
        if self._active is None:
            raise CaptureError("open されていません")
        return self._active

    def recv(self, timeout: float | None = None) -> RawFrame | None:
        return self._engine().recv(timeout)

    def stats(self) -> CaptureStats:
        return (self._active or self._primary).stats()

    def close(self) -> None:
        active = self._active
        if active is not None:
            active.close()  # 閉じた後も stats() で最終値を読めるよう _active は保持する

    def __enter__(self) -> AutoEngine:
        self.open()
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()
