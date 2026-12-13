"""API トークンの生成・照合。

  * トークンは `Authorization: Bearer <token>`(REST)か、WebSocket の最初のメッセージで渡す。**URL(クエリ)には載せない**
    (URL はログ・履歴・Referer に残る)。
  * 照合は、SHA-256 にしてから `hmac.compare_digest`(長さも含めて、一致するまでの時間が値に依らない)。
  * トークンの値は、ログにも、エラーメッセージにも出さない。
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets

_BEARER_RE = re.compile(r"[Bb][Ee][Aa][Rr][Ee][Rr] ([A-Za-z0-9._~+/=\-]{1,512})")


def new_token() -> str:
    """256 ビットの乱数(URL に安全な base64 で 43 文字)。"""
    return secrets.token_urlsafe(32)


def write_token_file(path: str, token: str) -> None:
    """トークンを新しいファイルに 0600 で書く(既にあれば失敗する。シンボリックリンクは追わない)。"""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, (token + "\n").encode("ascii"))
    finally:
        os.close(fd)


def bearer_token(header: str | None) -> str | None:
    """`Authorization` ヘッダから Bearer トークンを取り出す。形が違えば None。"""
    if header is None:
        return None
    m = _BEARER_RE.fullmatch(header)
    return m.group(1) if m else None


class TokenAuth:
    def __init__(self, token: str) -> None:
        self._digest = hashlib.sha256(token.encode("utf-8")).digest()

    def verify(self, presented: str | None) -> bool:
        digest = hashlib.sha256((presented or "").encode("utf-8", "replace")).digest()
        return hmac.compare_digest(digest, self._digest) and presented is not None
