"""文字列の小さな共通部品。"""

from __future__ import annotations

_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def ascii_lower(text: str) -> str:
    """英字(A-Z)だけを小文字にする(SQLite の LOWER と同じ。アラートの text 検索を、どの実装でも同じ結果にする)。"""
    return text.translate(_ASCII_LOWER)
