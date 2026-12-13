"""悪性 IP の一覧ファイルの読み込み(ローカルのファイルだけ。ネットワークからは取らない)。

形式: 1 行に 1 件、IP アドレスまたは CIDR。`#` 以降はコメント。行の先頭の語だけを読む(`1.2.3.0/24 ; SBL123` や `1.2.3.4,メモ` も読める)。
読めない行は数えて報告する(全部読めないファイルは、形式の誤りとしてエラー)。
ファイルは、シンボリックリンクを追わず、通常のファイルで、誰でも書き換えられる状態でないものだけ(一覧の差し替えで検知を無効にされない)。
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass

from netsentinel.core.errors import ConfigError
from netsentinel.detect.netset import IpSet

MAX_BYTES = 64 * 1024 * 1024
_SPLIT = re.compile(r"[\s,;#]")


@dataclass(frozen=True, slots=True)
class ListStats:
    path: str
    entries: int
    skipped: int
    examples: tuple[str, ...]  # 読めなかった行の例(最大 3 行)


def parse_lines(text: str, ipset: IpSet, path: str = "<string>") -> ListStats:
    entries = skipped = 0
    examples: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        token = _SPLIT.split(line, 1)[0]
        if not token:
            continue
        try:
            ipset.add_text(token)
        except ValueError as exc:
            if "項目が多すぎます" in str(exc):
                raise ConfigError(f"[detect.bad_ip] {path}: {exc}") from None
            skipped += 1
            if len(examples) < 3:
                examples.append(line[:60])
            continue
        entries += 1
    return ListStats(path, entries, skipped, tuple(examples))


def load_ip_list(path: str, ipset: IpSet) -> ListStats:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)  # NONBLOCK: FIFO を指定されても、書き手を待って固まらない
    except OSError as exc:
        raise ConfigError(f"[detect.bad_ip] files {path}: 開けません: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"[detect.bad_ip] files {path}: 通常のファイルではありません")
        if st.st_mode & stat.S_IWOTH:
            raise ConfigError(f"[detect.bad_ip] files {path}: 誰でも書き換えられる権限です。chmod o-w で直してください")
        if st.st_size > MAX_BYTES:
            raise ConfigError(f"[detect.bad_ip] files {path}: 大きすぎます({st.st_size} バイト。上限 {MAX_BYTES})")
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) > MAX_BYTES:
                raise ConfigError(f"[detect.bad_ip] files {path}: 大きすぎます")
    finally:
        os.close(fd)
    stats = parse_lines(b"".join(chunks).decode("utf-8", "replace"), ipset, path)
    if stats.entries == 0 and stats.skipped > 0:
        raise ConfigError(f"[detect.bad_ip] files {path}: IP アドレスとして読める行がありません(1 行目の例: {stats.examples[0]!r})")
    return stats
