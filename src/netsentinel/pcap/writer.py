"""pcap / pcapng ファイルの書き出し。

  PcapWriter    classic pcap。どのツールでも読める。**方向(IN/OUT)と ifindex は保存できない**(形式にない)。
  PcapNgWriter  pcapng(1.0)。インターフェース名と方向(epb_flags)も保存できる。タイムスタンプはナノ秒。

どちらも「1つの writer = 1つのファイル」。ファイルは新規作成のみ(既存ファイルは上書きしない)で、
権限は 0600(キャプチャにはパスワードや個人情報を含みうるため、他のユーザーには読ませない)。
書式はリトルエンディアン固定。フレームの時刻は 1970 年〜2106 年(32ビット秒)に限る。
"""

from __future__ import annotations

import os
import struct
from types import TracebackType
from typing import BinaryIO

from netsentinel.core.errors import PcapError
from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.pcap import formats as fmt

FILE_MODE = 0o600
_NS = 1_000_000_000
_MAX_TS_SEC = 0xFFFFFFFF


def _open_new(path: str | os.PathLike[str]) -> BinaryIO:
    """新規ファイルを 0600 で作る。既に存在すれば PcapError(うっかり上書きしない)。"""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, FILE_MODE)
    except FileExistsError:
        raise PcapError(f"すでにファイルがあります(上書きしません): {path}") from None
    except OSError as exc:
        raise PcapError(f"ファイルを作れません: {path}: {exc}") from exc
    return os.fdopen(fd, "wb")  # type: ignore[return-value]


class _BaseWriter:
    def __init__(self, target: str | os.PathLike[str] | BinaryIO, *, snaplen: int) -> None:
        if not 1 <= snaplen <= fmt.MAX_CAPLEN:
            raise PcapError(f"snaplen は 1〜{fmt.MAX_CAPLEN} で指定してください: {snaplen}")
        self.snaplen = snaplen
        self._owns_file = not hasattr(target, "write")
        self._file: BinaryIO = _open_new(target) if self._owns_file else target  # type: ignore[arg-type,assignment]
        self.frames_written = 0
        self.bytes_written = 0
        self.closed = False

    def _emit(self, blob: bytes) -> None:
        if self.closed:
            raise PcapError("閉じた writer には書けません")
        try:
            self._file.write(blob)
        except OSError as exc:
            raise PcapError(f"書き込みに失敗しました: {exc}") from exc
        self.bytes_written += len(blob)

    def flush(self) -> None:
        if not self.closed:
            try:
                self._file.flush()
            except OSError as exc:
                raise PcapError(f"書き込みに失敗しました: {exc}") from exc

    def close(self) -> None:
        if self.closed:
            return
        try:
            self.flush()
        finally:
            self.closed = True
            if self._owns_file:
                self._file.close()

    def __enter__(self):  # noqa: ANN204
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()

    @staticmethod
    def _check_timestamp(ts_ns: int) -> tuple[int, int]:
        sec, frac = divmod(ts_ns, _NS)
        if ts_ns < 0 or sec > _MAX_TS_SEC:
            raise PcapError(f"時刻が pcap で表せる範囲(1970〜2106年)を超えています: ts_ns={ts_ns}")
        return sec, frac

    def _clip(self, frame: RawFrame) -> bytes:
        data = frame.data
        return data if len(data) <= self.snaplen else data[:self.snaplen]


class PcapWriter(_BaseWriter):
    """classic pcap。1ファイルにつきリンク層は1種類(最初に決める)。"""

    def __init__(self, target: str | os.PathLike[str] | BinaryIO, *, link_type: LinkType = LinkType.ETHERNET,
                 snaplen: int = fmt.DEFAULT_SNAPLEN, nanosecond: bool = True) -> None:
        super().__init__(target, snaplen=snaplen)
        self.link_type = link_type
        self.nanosecond = nanosecond
        self._record = struct.Struct("<IIII")
        magic = fmt.MAGIC_NSEC if nanosecond else fmt.MAGIC_USEC
        self._emit(struct.pack("<IHHiIII", magic, *fmt.PCAP_VERSION, 0, 0, snaplen, int(link_type)))

    def write(self, frame: RawFrame) -> None:
        if frame.link_type != self.link_type:
            raise PcapError(f"このファイルのリンク層は {self.link_type.name} です。{frame.link_type.name} は書けません"
                            f"(pcapng を使うか、ファイルを分けてください)")
        sec, frac = self._check_timestamp(frame.ts_ns)
        data = self._clip(frame)
        wire_len = max(frame.wire_len, len(data))  # 元の長さは切り詰め後より小さくならない
        self._emit(self._record.pack(sec, frac if self.nanosecond else frac // 1000, len(data), wire_len) + data)
        self.frames_written += 1


class PcapNgWriter(_BaseWriter):
    """pcapng。インターフェース(ifindex, 名前, リンク層)ごとに IDB を自動で作る。"""

    def __init__(self, target: str | os.PathLike[str] | BinaryIO, *, snaplen: int = fmt.DEFAULT_SNAPLEN,
                 application: str = "NetSentinel") -> None:
        super().__init__(target, snaplen=snaplen)
        self._interfaces: dict[tuple[int, str, LinkType], int] = {}
        shb_body = struct.pack("<IHHq", fmt.BYTE_ORDER_MAGIC, 1, 0, -1) + _option(fmt.OPT_SHB_USERAPPL,
                                                                                   application.encode()) + _END
        self._emit(_block(fmt.BLOCK_SHB, shb_body))

    def _interface_id(self, frame: RawFrame) -> int:
        key = (frame.ifindex, frame.iface, frame.link_type)
        found = self._interfaces.get(key)
        if found is not None:
            return found
        options = b""
        if frame.iface:
            options += _option(fmt.OPT_IF_NAME, frame.iface.encode("utf-8")[:255])
        options += _option(fmt.OPT_IF_TSRESOL, bytes([9])) + _END  # ナノ秒
        body = struct.pack("<HHI", int(frame.link_type), 0, self.snaplen) + options
        self._emit(_block(fmt.BLOCK_IDB, body))
        self._interfaces[key] = len(self._interfaces)
        return self._interfaces[key]

    def write(self, frame: RawFrame) -> None:
        sec, frac = self._check_timestamp(frame.ts_ns)
        iface_id = self._interface_id(frame)
        data = self._clip(frame)
        wire_len = max(frame.wire_len, len(data))
        ticks = sec * _NS + frac
        body = struct.pack("<IIIII", iface_id, ticks >> 32, ticks & 0xFFFFFFFF, len(data), wire_len)
        body += data + b"\0" * (-len(data) % 4)
        direction = {Direction.IN: 1, Direction.OUT: 2}.get(frame.direction)
        if direction is not None:
            body += _option(fmt.OPT_EPB_FLAGS, struct.pack("<I", direction)) + _END
        self._emit(_block(fmt.BLOCK_EPB, body))
        self.frames_written += 1


_END = struct.pack("<HH", fmt.OPT_END, 0)


def _option(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + value + b"\0" * (-len(value) % 4)


def _block(block_type: int, body: bytes) -> bytes:
    assert len(body) % 4 == 0, "ブロックの中身は 4 バイト境界に揃えること"
    total = 12 + len(body)
    return struct.pack("<II", block_type, total) + body + struct.pack("<I", total)


def open_writer(path: str | os.PathLike[str], *, file_format: str = "pcap", link_type: LinkType = LinkType.ETHERNET,
                snaplen: int = fmt.DEFAULT_SNAPLEN, nanosecond: bool = True) -> PcapWriter | PcapNgWriter:
    """形式名("pcap" | "pcapng")から writer を作る。"""
    if file_format == "pcap":
        return PcapWriter(path, link_type=link_type, snaplen=snaplen, nanosecond=nanosecond)
    if file_format == "pcapng":
        return PcapNgWriter(path, snaplen=snaplen)
    raise PcapError(f"未対応の形式です: {file_format!r}(pcap / pcapng)")


def default_extension(file_format: str) -> str:
    return ".pcapng" if file_format == "pcapng" else ".pcap"


__all__ = ["PcapWriter", "PcapNgWriter", "open_writer", "default_extension", "FILE_MODE"]
