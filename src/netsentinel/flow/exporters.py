"""FlowExporter の基本実装。DB や統計に渡す実装は、後の Step で同じ形(on_flow / close)で並ぶ。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import IO

from netsentinel.core.models import FlowRecord


class ListExporter:
    """メモリに溜める(テスト・小さなファイルの解析用)。上限を超えたら古いものから捨てる。"""

    def __init__(self, max_records: int | None = None) -> None:
        self.records: list[FlowRecord] = []
        self.dropped = 0
        self.closed = False
        self._max = max_records

    def on_flow(self, record: FlowRecord) -> None:
        self.records.append(record)
        if self._max is not None and len(self.records) > self._max:
            del self.records[0]
            self.dropped += 1

    def close(self) -> None:
        self.closed = True


class JsonLinesExporter:
    """1 フロー 1 行の JSON(JSON Lines)でファイルに追記する。"""

    def __init__(self, path: str | Path | IO[str]) -> None:
        self._owns = not hasattr(path, "write")
        self._file: IO[str] = open(path, "a", encoding="utf-8") if self._owns else path  # type: ignore[arg-type,assignment]
        self.written = 0

    def on_flow(self, record: FlowRecord) -> None:
        self._file.write(json.dumps(record.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n")
        self.written += 1

    def close(self) -> None:
        if self._owns:
            if not self._file.closed:
                self._file.close()
        else:
            self._file.flush()
