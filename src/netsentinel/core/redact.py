"""秘密を、ログ・表示に出さないための小さな道具。"""

from __future__ import annotations

import re


def redact_dsn(dsn: str) -> str:
    """ログ・表示用に、接続文字列のパスワードを隠す(URL 形式 postgresql://u:pw@h/db と key=value 形式の両方)。"""
    out = re.sub(r"(://[^:/@\s]*:)\S*@", r"\1***@", dsn)  # パスワードに @ が混ざっていても、最後の @ までを隠す
    out = re.sub(r"(\bpassword\s*=\s*)('([^'\\]|\\.)*'|\S+)", r"\1***", out, flags=re.IGNORECASE)
    return out
