"""健全性の「変化」を、イベントの記録にする(毎秒ではなく、出現・レベルの変化・回復のときだけ)。

DB に「いつ、何が見えていなかったか」を残すためのもの。例: 10:03 drops WARN → 10:05 drops CRITICAL → 10:09 drops 回復。
"""

from __future__ import annotations

from collections.abc import Callable

from netsentinel.core.models import HealthEvent, HealthLevel, HealthReport


class HealthEventRecorder:
    def __init__(self, emit: Callable[[HealthEvent], None]) -> None:
        self._emit = emit
        self._active: dict[str, HealthLevel] = {}

    def update(self, report: HealthReport, now_ns: int) -> int:
        """今回の判定を反映し、出したイベントの数を返す。"""
        n = 0
        now_codes = {i.code: i for i in report.issues}
        for code, issue in now_codes.items():
            if self._active.get(code) != issue.level:  # 新しく出た、またはレベルが変わった
                self._emit(HealthEvent(now_ns, int(issue.level), code, issue.message))
                n += 1
        for code in list(self._active):
            if code not in now_codes:  # 解消した
                self._emit(HealthEvent(now_ns, int(HealthLevel.OK), code, f"回復: {code}"))
                n += 1
        self._active = {c: i.level for c, i in now_codes.items()}
        return n

    @property
    def active(self) -> dict[str, HealthLevel]:
        return dict(self._active)
