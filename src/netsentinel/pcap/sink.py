"""受け取ったフレームを pcap / pcapng ファイルに保存する FrameSink(ローテーション付き)。

  PcapSink("out.pcap")                                        → 1ファイル(ちょうどそのパス)
  PcapSink("cap/lan.pcap", max_bytes_per_file=50_000_000, max_files=20)
                                                              → cap/lan-00001.pcap, lan-00002.pcap, ...
                                                                古いものから消して、直近20ファイルだけを残す

ディスクを埋めないための2つの上限(max_bytes_per_file / max_files)を、最初から持たせてある。
上限なしで使うのは、ファイル変換のような「入力が有限」の場合だけにすること。
保存するのは、キャプチャした分(= agent に頼んだ snaplen まで)で、sink 側の snaplen でさらに切り詰められる。
ファイルは 0600、ディレクトリを作る場合は 0700(中身は通信の内容を含みうる)。

classic pcap は1ファイル1リンク層なので、リンク層が変わったら新しいファイルに切り替える(連番の名前のとき)。
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

from netsentinel.core.errors import PcapError
from netsentinel.core.models import FrameBatch, LinkType
from netsentinel.pcap import formats as fmt
from netsentinel.pcap.writer import PcapNgWriter, PcapWriter, open_writer

log = logging.getLogger(__name__)

_RECORD_OVERHEAD = 16 + 8  # 1フレームあたりの、ヘッダとパディングの概算(ローテーション判定用)
DIR_MODE = 0o700


class PcapSink:
    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        file_format: str = "pcap",
        snaplen: int = fmt.DEFAULT_SNAPLEN,
        nanosecond: bool = True,
        max_bytes_per_file: int | None = None,
        max_files: int | None = None,
        flush_every_batch: bool = True,
    ) -> None:
        if file_format not in ("pcap", "pcapng"):
            raise PcapError(f"未対応の形式です: {file_format!r}")
        if max_bytes_per_file is not None and max_bytes_per_file < 1024:
            raise PcapError("max_bytes_per_file は 1024 以上にしてください")
        if max_files is not None and (max_files < 1 or max_bytes_per_file is None):
            raise PcapError("max_files は 1 以上で、max_bytes_per_file と一緒に指定してください")
        self._path = Path(path)
        self._format = file_format
        self._snaplen = snaplen
        self._nanosecond = nanosecond
        self._max_bytes = max_bytes_per_file
        self._max_files = max_files
        self._flush_every_batch = flush_every_batch
        self._rotating = max_bytes_per_file is not None
        self._writer: PcapWriter | PcapNgWriter | None = None
        self._index = 0
        self.paths: list[Path] = []  # 作ったファイル(古いものを消したら、一覧からも外す)
        self.frames_written = 0
        self.files_deleted = 0
        self.closed = False
        self._ensure_directory()
        if not self._rotating and self._path.exists():
            raise PcapError(f"すでにファイルがあります(上書きしません): {self._path}")  # 開始前に分かる誤りは、開始前に知らせる
        self._first_free_index()

    @property
    def current_path(self) -> Path | None:
        return self.paths[-1] if self.paths else None

    # ---- FrameSink ----
    def handle(self, batch: FrameBatch) -> None:
        if self.closed:
            raise PcapError("閉じた PcapSink には書けません")
        for frame in batch.frames:
            writer = self._writer
            if writer is None or self._must_rotate(writer, frame.link_type, len(frame.data)):
                writer = self._rotate(frame.link_type)
            writer.write(frame)
            self.frames_written += 1
        if self._flush_every_batch and self._writer is not None:
            self._writer.flush()

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        writer, self._writer = self._writer, None
        if writer is not None:
            writer.close()

    # ---- ファイルの切り替え ----
    def _must_rotate(self, writer: PcapWriter | PcapNgWriter, link_type: LinkType, size: int) -> bool:
        if isinstance(writer, PcapWriter) and writer.link_type != link_type:
            if not self._rotating:
                raise PcapError("リンク層の異なるフレームが混在しています。pcapng を使うか、ローテーションを有効にしてください")
            return True
        if self._max_bytes is None or writer.frames_written == 0:
            return False  # 1フレームも入っていないファイルは、大きなフレーム1つでも必ず書く
        return writer.bytes_written + size + _RECORD_OVERHEAD > self._max_bytes

    def _rotate(self, link_type: LinkType) -> PcapWriter | PcapNgWriter:
        if self._writer is not None:
            self._writer.close()
            self._writer = None
        path = self._next_path()
        self._writer = open_writer(path, file_format=self._format, link_type=link_type,
                                   snaplen=self._snaplen, nanosecond=self._nanosecond)
        self.paths.append(path)
        self._prune()
        return self._writer

    def _next_path(self) -> Path:
        if not self._rotating:
            return self._path
        self._index += 1
        return self._path.with_name(f"{self._path.stem}-{self._index:05d}{self._path.suffix}")

    def _first_free_index(self) -> None:
        """既存の連番ファイルがあれば、その続きから番号を振る(再起動しても上書き・衝突しない)。"""
        if not self._rotating:
            return
        highest = 0
        prefix, suffix = f"{self._path.stem}-", self._path.suffix
        for entry in self._path.parent.iterdir():
            name = entry.name
            if name.startswith(prefix) and name.endswith(suffix):
                digits = name[len(prefix):len(name) - len(suffix)]
                if digits.isdigit():
                    highest = max(highest, int(digits))
        self._index = highest

    def _prune(self) -> None:
        if self._max_files is None:
            return
        while len(self.paths) > self._max_files:
            oldest = self.paths.pop(0)
            try:
                oldest.unlink()
                self.files_deleted += 1
            except OSError as exc:
                log.warning("古いキャプチャファイルを削除できません: %s: %s", oldest, exc)

    def _ensure_directory(self) -> None:
        parent = self._path.parent
        if not parent.exists():
            try:
                parent.mkdir(mode=DIR_MODE, parents=True)
            except OSError as exc:
                raise PcapError(f"保存先のディレクトリを作れません: {parent}: {exc}") from exc
