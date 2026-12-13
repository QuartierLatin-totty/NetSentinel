"""時刻の指定の読み取り(CLI と API で共通)。"""

from __future__ import annotations

import re
from datetime import UTC, datetime

_NS = 1_000_000_000


def parse_when(text: str, now_ns: int) -> int:
    """時刻の指定を ns(UNIX)にする。"90s" "30m" "2h" "7d"(いまからの過去)/ UNIX 秒 / ISO 8601(タイムゾーンなしは UTC)。"""
    t = text.strip()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd])", t)
    if m:
        return now_ns - int(float(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)] * _NS)
    if re.fullmatch(r"\d+(\.\d+)?", t):
        return int(float(t) * _NS)
    try:
        dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"時刻として読めません: {text!r}(例: 30m, 2h, 7d, 1700000000, 2026-11-26T09:00:00+09:00)") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp() * _NS)
