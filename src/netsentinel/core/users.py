"""OS のユーザー名から uid を調べる。

agent と core は、相手を SO_PEERCRED の uid で確かめる。uid の番号は環境ごとに違うので、
設定や起動引数では名前で指定し、起動時にここで番号にする。
"""

from __future__ import annotations

import pwd
from collections.abc import Iterable


def resolve_user_uids(names: Iterable[str]) -> frozenset[int]:
    """ユーザー名の一覧を uid の集合にする。無いユーザーがあれば ValueError(黙って飛ばさない)。"""
    uids = set()
    for name in names:
        try:
            uids.add(pwd.getpwnam(name).pw_uid)
        except (KeyError, ValueError):
            raise ValueError(f"ユーザー {name!r} がこのシステムにありません。"
                             "docs/install.md の手順でユーザーを作ったか、綴りを確かめてください") from None
    return frozenset(uids)
