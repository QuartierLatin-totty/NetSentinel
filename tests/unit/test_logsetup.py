"""ログ統一: 1 行に収まること(ログ行の偽造防止)、JSON、0600 のファイル、回転、ルートロガーに触れないこと。"""

from __future__ import annotations

import io
import json
import logging
import stat
from pathlib import Path

import pytest

from netsentinel.config import LoggingSection, escape_control, setup_logging


@pytest.fixture(autouse=True)
def clean_logger():
    yield
    lg = logging.getLogger("netsentinel")
    for h in list(lg.handlers):
        lg.removeHandler(h)
        h.close()
    lg.propagate = True
    lg.setLevel(logging.NOTSET)


@pytest.mark.parametrize("text,expected", [
    ("plain 日本語", "plain 日本語"), ("a\nb", "a\\x0ab"), ("a\r\nb", "a\\x0d\\x0ab"), ("\x1b[2J", "\\x1b[2J"),
    ("tab\there", "tab\\x09here"), ("a b", "a\\u2028b"), ("a‮b", "a\\u202eb"), ("\x00", "\\x00"),
    ("\x85", "\\x85"), ("\U000e0001", "\\U000e0001")])
def test_escape_control(text: str, expected: str) -> None:
    assert escape_control(text) == expected


def test_text_format_is_one_line_even_with_hostile_message() -> None:
    buf = io.StringIO()
    log = setup_logging(LoggingSection(), stream=buf)
    log.warning("dns name: %s", "evil.com\n2026-01-01 00:00:00 CRITICAL netsentinel: FAKE ENTRY\x1b[2J")
    out = buf.getvalue()
    assert out.count("\n") == 1 and "\x1b" not in out  # 偽の行を作れない
    assert "WARNING netsentinel: dns name: evil.com\\x0a2026" in out


def test_text_format_keeps_tracebacks_multiline() -> None:
    buf = io.StringIO()
    log = setup_logging(LoggingSection(), stream=buf)
    try:
        raise ValueError("boom")
    except ValueError:
        log.exception("failed")
    assert "Traceback" in buf.getvalue() and buf.getvalue().count("\n") > 2


def test_logger_name_is_escaped_too() -> None:
    buf = io.StringIO()
    setup_logging(LoggingSection(), stream=buf)
    logging.getLogger("netsentinel").getChild("a\nb").error("x")
    assert buf.getvalue().count("\n") == 1


def test_json_format_one_object_per_line_with_extra_fields() -> None:
    buf = io.StringIO()
    log = setup_logging(LoggingSection(format="json"), stream=buf)
    log.error("hello\n世界 %d", 5, extra={"fields": {"iface": "eth0", "msg": "ignored"}})
    try:
        raise RuntimeError("x")
    except RuntimeError:
        log.exception("bad")
    lines = buf.getvalue().splitlines()
    first, second = json.loads(lines[0]), json.loads(lines[1])
    assert first["level"] == "ERROR" and first["msg"] == "hello\n世界 5" and first["iface"] == "eth0" and first["logger"] == "netsentinel"
    assert first["ts"][:2] == "20" and "msg" in first and first["msg"] != "ignored"  # 予約キーは上書きさせない
    assert "RuntimeError" in second["exc"]


def test_level_filters() -> None:
    buf = io.StringIO()
    log = setup_logging(LoggingSection(level="WARNING"), stream=buf)
    log.info("quiet")
    log.warning("loud")
    assert "quiet" not in buf.getvalue() and "loud" in buf.getvalue()


def test_file_is_private_rotates_and_is_not_followed_through_symlinks(tmp_path: Path) -> None:
    path = tmp_path / "ns.log"
    log = setup_logging(LoggingSection(file=str(path), max_bytes=1024, backups=2), stream=io.StringIO())
    for i in range(200):
        log.info("line %d %s", i, "x" * 50)
    for h in log.handlers:
        h.flush()
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["ns.log", "ns.log.1", "ns.log.2"]  # backups=2 で頭打ち
    for p in tmp_path.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o600  # 回転後の新しいファイルも 0600
    target = tmp_path / "victim"
    target.write_text("keep")
    link = tmp_path / "evil.log"
    link.symlink_to(target)
    with pytest.raises(OSError):
        setup_logging(LoggingSection(file=str(link)), stream=io.StringIO())  # 他のファイルへ書かせない
    assert target.read_text() == "keep"


def test_setup_is_idempotent_and_leaves_foreign_handlers_and_root_alone() -> None:
    root_handlers = list(logging.getLogger().handlers)
    lg = logging.getLogger("netsentinel")
    foreign = logging.NullHandler()
    lg.addHandler(foreign)
    for _ in range(3):
        setup_logging(LoggingSection(), stream=io.StringIO())
    ours = [h for h in lg.handlers if getattr(h, "_netsentinel_handler", False)]
    assert len(ours) == 1 and foreign in lg.handlers  # 呼ぶたびに、自分のものだけ入れ替える
    assert logging.getLogger().handlers == root_handlers and lg.propagate is False
