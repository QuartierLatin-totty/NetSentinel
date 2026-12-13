"""systemd への通知(sd_notify): READY / STATUS / WATCHDOG / STOPPING。

ライブラリ(python-systemd)を使わず、NOTIFY_SOCKET に UNIX データグラムを送るだけで足りる(プロトコルが単純)。
NOTIFY_SOCKET が無ければ(端末で直接起動したときなど)、何もしない。
"""

from __future__ import annotations

import os
import socket
import time
from collections.abc import Mapping


def sd_notify(state: str, env: Mapping[str, str] | None = None) -> bool:
    """state(例: "READY=1\\nSTATUS=...")を送る。送れたら True。ソケットが無い・送れないときは False(例外にしない)。"""
    env = os.environ if env is None else env
    path = env.get("NOTIFY_SOCKET", "")
    if not path:
        return False
    if path.startswith("@"):
        path = "\0" + path[1:]  # 抽象ソケット
    elif not path.startswith("/"):
        return False
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC)
    try:
        sock.settimeout(1.0)
        sock.sendto(state.encode("utf-8"), path)
        return True
    except OSError:
        return False
    finally:
        sock.close()


def watchdog_interval_s(env: Mapping[str, str] | None = None, pid: int | None = None) -> float | None:
    """WATCHDOG_USEC があれば、通知すべき間隔(その半分)を秒で返す。WATCHDOG_PID が別のプロセスを指していれば None。"""
    env = os.environ if env is None else env
    usec = env.get("WATCHDOG_USEC", "")
    if not (usec.isascii() and usec.isdecimal()) or int(usec) <= 0:
        return None
    target = env.get("WATCHDOG_PID", "")
    if target and target != str(os.getpid() if pid is None else pid):
        return None
    return int(usec) / 1e6 / 2


def clean_status(text: str, limit: int = 200) -> str:
    """STATUS= に入れてよい形にする(改行・制御文字を除く。プロトコルは 1 行 1 項目)。"""
    out = "".join(" " if (ch in "\r\n\t" or ord(ch) < 32 or ord(ch) == 127) else ch for ch in text)
    return out[:limit]


class Notifier:
    """READY / STATUS / WATCHDOG / STOPPING をまとめた呼び出し口。enabled=False なら何もしない。"""

    def __init__(self, enabled: bool = True, env: Mapping[str, str] | None = None, clock=time.monotonic) -> None:
        self._env = os.environ if env is None else env
        self.enabled = enabled and bool(self._env.get("NOTIFY_SOCKET"))
        self._wd = watchdog_interval_s(self._env) if self.enabled else None
        self._clock = clock
        self._last_wd = float("-inf")
        self.sent: list[str] = []  # テスト・診断用(送った内容の記録。直近 50 件)

    def _send(self, state: str) -> bool:
        if not self.enabled:
            return False
        self.sent = [*self.sent[-49:], state]
        return sd_notify(state, self._env)

    def ready(self, status: str = "") -> bool:
        return self._send("READY=1" + (f"\nSTATUS={clean_status(status)}" if status else ""))

    def status(self, status: str) -> bool:
        return self._send(f"STATUS={clean_status(status)}")

    def watchdog(self) -> bool:
        """間隔(WATCHDOG_USEC の半分)が来ていれば WATCHDOG=1 を送る。毎秒呼んでよい。"""
        if self._wd is None:
            return False
        now = self._clock()
        if now - self._last_wd < self._wd:
            return False
        self._last_wd = now
        return self._send("WATCHDOG=1")

    def stopping(self) -> bool:
        return self._send("STOPPING=1")
