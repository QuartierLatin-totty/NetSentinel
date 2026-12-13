"""ファイルを先読みしながら「n バイトちょうど」を取り出す小さなバッファ。

1レコードごとに read() を呼ぶと遅いので、大きな塊で読み、メモリ上で切り出す。
"""

from __future__ import annotations

from typing import BinaryIO

CHUNK = 1 << 20  # 1MiB


class ChunkedReader:
    def __init__(self, fileobj: BinaryIO) -> None:
        self._file = fileobj
        self._buf = b""
        self._pos = 0
        self._eof = False
        self.offset = 0  # ファイル先頭からの、ここまでに消費したバイト数(エラーメッセージ用)

    def take(self, n: int) -> bytes | None:
        """ちょうど n バイトを返す。足りないまま EOF になったら None(読み取り位置は進めない)。"""
        if n < 0:
            raise ValueError("n must be >= 0")
        while len(self._buf) - self._pos < n:
            if self._eof:
                return None
            chunk = self._file.read(max(CHUNK, n))
            if not chunk:
                self._eof = True
                return None
            # 消費済みの部分を捨てながら連結する
            self._buf = self._buf[self._pos:] + chunk
            self._pos = 0
        out = self._buf[self._pos:self._pos + n]
        self._pos += n
        self.offset += n
        return out

    def at_eof(self) -> bool:
        """これ以上1バイトも読めないなら True(読めるかを実際に確かめる)。"""
        if len(self._buf) - self._pos > 0:
            return False
        if self._eof:
            return True
        chunk = self._file.read(CHUNK)
        if not chunk:
            self._eof = True
            return True
        self._buf, self._pos = chunk, 0
        return False

    def remaining_buffered(self) -> int:
        return len(self._buf) - self._pos
