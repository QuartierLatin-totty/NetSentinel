"""ログの統一設定。パケットの内容(DNS 名など)が入りうるログが、行の偽造や端末の乗っ取りに使われないようにする。

  * text: 人が読む形式。メッセージ中の制御文字(改行・ESC など)は \\xNN にして、**必ず 1 行**にする
    (攻撃者が DNS 名に改行を入れて、偽のログ行を作れないように)。例外のトレースバックだけは複数行のまま。
  * json: 1 行 1 JSON(ログ基盤向け)。JSON のエスケープで同じ安全が得られる。
  * ファイルは 0600 で作る(通信の情報が入りうる)。回転する。標準エラーにも出す(systemd なら journal へ)。
`netsentinel` ロガーだけを設定し、ルートロガー(他のライブラリや呼び出し側)には触れない。
"""

from __future__ import annotations

import copy
import json
import logging
import logging.handlers
import os
import sys
import unicodedata
from typing import IO

from netsentinel.config.schema import LoggingSection

_MARK = "_netsentinel_handler"


def escape_control(text: str) -> str:
    """制御文字・書式文字・行/段落区切りを \\xNN / \\uNNNN にする(1 行に収め、端末の制御列を無害にする)。"""
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat[0] == "C" or cat in ("Zl", "Zp"):
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


class SafeTextFormatter(logging.Formatter):
    def __init__(self) -> None:
        super().__init__("%(asctime)s %(levelname)s %(name)s: %(message)s")

    def format(self, record: logging.LogRecord) -> str:
        safe = copy.copy(record)
        safe.msg, safe.args = escape_control(record.getMessage()), None
        safe.name = escape_control(record.name)
        return super().format(safe)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        doc = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"), "level": record.levelname, "logger": record.name,
               "msg": record.getMessage()}
        if record.exc_info:
            doc["exc"] = self.formatException(record.exc_info)
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            doc.update({k: v for k, v in extra.items() if k not in doc})
        return json.dumps(doc, ensure_ascii=False, separators=(",", ":"), default=str)


class _PrivateRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """新しく作るファイルを 0600 にする(回転後の新しいファイルも)。"""

    def _open(self) -> IO[str]:
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        return os.fdopen(fd, "a", encoding=self.encoding or "utf-8")


def setup_logging(cfg: LoggingSection, *, stream: IO[str] | None = None, name: str = "netsentinel") -> logging.Logger:
    """`netsentinel` ロガーを設定する(何度呼んでも、自分が付けたハンドラだけを入れ替える)。"""
    logger = logging.getLogger(name)
    for h in list(logger.handlers):
        if getattr(h, _MARK, False):
            logger.removeHandler(h)
            h.close()
    formatter: logging.Formatter = JsonFormatter() if cfg.format == "json" else SafeTextFormatter()
    handlers: list[logging.Handler] = [logging.StreamHandler(stream if stream is not None else sys.stderr)]
    if cfg.file:
        handlers.append(_PrivateRotatingFileHandler(cfg.file, maxBytes=cfg.max_bytes, backupCount=cfg.backups, encoding="utf-8"))
    for h in handlers:
        h.setFormatter(formatter)
        setattr(h, _MARK, True)
        logger.addHandler(h)
    logger.setLevel(cfg.level)
    logger.propagate = False  # ルートに伝えない(二重出力と、別の形式での出力を防ぐ)
    return logger
