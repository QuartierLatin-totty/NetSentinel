"""一覧ファイル(JA4・悪性ドメインなど)を、安全に読む共通の関数。

ip 一覧(iplist.py)と同じ作法: シンボリックリンクを追わない・通常のファイルだけ・誰でも書き換えられる権限は拒否・大きさに上限。
中身の解釈(1 行をどう読むか)は呼び出し側が行う。
"""

from __future__ import annotations

import os
import stat

from netsentinel.core.errors import ConfigError

MAX_LIST_BYTES = 1024 * 1024


def read_safe_text(path: str, label: str, max_bytes: int = MAX_LIST_BYTES) -> str:
    """label は、エラーメッセージの先頭に付ける設定名(例: "[detect.ja4] watch_files")。読めなければ ConfigError。"""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        raise ConfigError(f"{label} {path}: 開けません: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"{label} {path}: 通常のファイルではありません")
        if st.st_mode & stat.S_IWOTH:
            raise ConfigError(f"{label} {path}: 誰でも書き換えられる権限です。chmod o-w で直してください")
        if st.st_size > max_bytes:
            raise ConfigError(f"{label} {path}: 大きすぎます({st.st_size} バイト。上限 {max_bytes})")
        data = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise ConfigError(f"{label} {path}: 大きすぎます")
    return data.decode("utf-8", "replace")
