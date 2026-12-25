"""クエリ文字列の厳格な読み取り。未知のキー・重複・範囲外はすべて 400(黙って無視しない)。"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl

from netsentinel.core.timespec import parse_when

MAX_QUERY_LEN = 1024


class ApiHttpError(Exception):
    """HTTP のエラー応答にする例外。message は利用者向け(内部の詳細を入れない)。"""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def bad_request(message: str) -> ApiHttpError:
    return ApiHttpError(400, "bad_request", message)


def p_int(lo: int, hi: int) -> Callable[[str], int]:
    def conv(text: str) -> int:
        if not text.isascii() or not text.isdigit() or len(text) > 12:
            raise ValueError(f"{lo}〜{hi} の整数で指定してください")
        value = int(text)
        if not lo <= value <= hi:
            raise ValueError(f"{lo}〜{hi} の整数で指定してください")
        return value

    return conv


def p_choice(*options: str) -> Callable[[str], str]:
    def conv(text: str) -> str:
        if text not in options:
            raise ValueError(f"{' / '.join(options)} のいずれか")
        return text

    return conv


def p_ip(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValueError("IP アドレスとして読めません") from None


_JA4_RE = re.compile(r"^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")


def p_ja4(text: str) -> str:
    if not _JA4_RE.match(text):
        raise ValueError("JA4 の形(例: t13d1516h2_8daaf6152771_e5627efa2ab1)で指定してください")
    return text


def p_sni(text: str) -> str:
    """SNI(ホスト名)。探すためだけの文字列なので、長さと文字だけを確かめる(SQL には、値として渡す)。"""
    if not text or len(text) > 253 or not text.isascii() or not text.isprintable():
        raise ValueError("SNI は 253 文字までの、表示できる ASCII 文字で指定してください")
    return text.lower()


_WORD_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def p_word(text: str) -> str:
    """検知の種類(kind)など、短い識別子。"""
    if not _WORD_RE.match(text):
        raise ValueError("英数字と _ . : - だけの、64 文字までで指定してください")
    return text


def p_text(text: str) -> str:
    """アラートの文の検索語(値として DB に渡す。% や _ は、ただの文字として探す)。"""
    if not text or len(text) > 64 or not text.isprintable():
        raise ValueError("1〜64 文字の、表示できる文字で指定してください")
    return text


def p_resolution(text: str) -> int:
    return int(p_choice("60", "300", "900", "3600")(text))


def p_time(now_ns: int) -> Callable[[str], int]:
    def conv(text: str) -> int:
        if len(text) > 64:
            raise ValueError("長すぎます")
        return parse_when(text, now_ns)

    return conv


def parse_query(raw: str, spec: dict[str, Callable[[str], Any]]) -> dict[str, Any]:
    """raw(`?` なしのクエリ文字列)を spec(キー → 変換関数)に従って読む。指定の無いキーは結果に入らない。"""
    if len(raw) > MAX_QUERY_LEN:
        raise ApiHttpError(414, "uri_too_long", "クエリが長すぎます")
    try:
        pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=bool(raw), max_num_fields=16, encoding="utf-8", errors="strict")
    except ValueError:
        raise bad_request("クエリ文字列を読めません") from None
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key not in spec:
            raise bad_request(f"不明なパラメータです: {key[:40]!r}(使えるもの: {', '.join(sorted(spec)) or 'なし'})")
        if key in out:
            raise bad_request(f"{key} が重複しています")
        try:
            out[key] = spec[key](value)
        except ValueError as exc:
            raise bad_request(f"{key}: {exc}") from None
    return out
