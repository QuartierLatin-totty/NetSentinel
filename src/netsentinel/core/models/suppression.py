"""誤検知の抑止(Step 22): 「この検知は誤検知だった」と人が記録した、期限つきの規則。

* 規則は **人が CLI で作る**(`netsentinel suppress add`)。API・画面・検知器・対応(response)は作れない・変えられない。
* 規則に当てはまるアラートは、出さずに捨てる(数だけ数える)。**捨てる方向にしか働かない**: 規則があっても、遮断が増えることはない。
* 必ず期限を持つ(MAX_TTL_S 以下)。検知器そのものを止めたいときは、設定の `enabled = false` を使う
  (規則には、detector のほかに kind / src / dst / subject のどれか 1 つ以上が必要)。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from netsentinel.core.models.alert import Alert

MAX_TTL_S = 365 * 86_400
MAX_TEXT = 200
MAX_REASON = 300
MAX_ACTIVE = 1000  # 同時に有効な規則の上限(毎アラートの照合を軽く保つ)


@dataclass(frozen=True, slots=True)
class Suppression:
    """id は保存時に決まる(0 = 未保存)。時刻は UNIX ナノ秒。kind / src / dst / subject が "" のものは「何でもよい」。"""

    id: int
    created_ns: int
    expires_ns: int
    detector: str
    kind: str = ""
    src: str = ""
    dst: str = ""
    subject: str = ""
    reason: str = ""
    actor: str = ""

    def __post_init__(self) -> None:
        if not self.detector or len(self.detector) > 40:
            raise ValueError("detector は 1〜40 文字")
        if not (self.kind or self.src or self.dst or self.subject):
            raise ValueError("kind / src / dst / subject のどれか 1 つ以上で絞ってください(検知器ごと止めたいときは、設定の enabled = false)")
        for name in ("kind", "subject"):
            if len(getattr(self, name)) > MAX_TEXT:
                raise ValueError(f"{name} は {MAX_TEXT} 文字以下")
        for name in ("src", "dst"):
            v = getattr(self, name)
            if v:
                try:
                    if str(ipaddress.ip_address(v)) != v:
                        raise ValueError
                except ValueError:
                    raise ValueError(f"{name} は、正規の形の IP アドレスで(例: 192.0.2.1): {v!r}") from None
        if len(self.reason) > MAX_REASON:
            raise ValueError(f"reason は {MAX_REASON} 文字以下")
        if self.expires_ns <= self.created_ns:
            raise ValueError("期限は、作った時刻より後に")
        if self.expires_ns - self.created_ns > MAX_TTL_S * 1_000_000_000:
            raise ValueError(f"期限は、最長 {MAX_TTL_S // 86_400} 日")

    def active(self, now_ns: int) -> bool:
        return self.created_ns <= now_ns < self.expires_ns

    def matches(self, alert: Alert) -> bool:
        """時刻は見ない(有効な規則だけを渡す)。指定した項目が、すべて一致すること(完全一致)。"""
        return (alert.detector == self.detector and (not self.kind or alert.kind == self.kind) and (not self.src or alert.src == self.src)
                and (not self.dst or alert.dst == self.dst) and (not self.subject or alert.subject == self.subject))

    def to_dict(self, now_ns: int | None = None) -> dict[str, object]:
        d: dict[str, object] = {"id": self.id, "created_ns": self.created_ns, "expires_ns": self.expires_ns, "detector": self.detector,
                                "kind": self.kind, "src": self.src, "dst": self.dst, "subject": self.subject, "reason": self.reason, "actor": self.actor}
        if now_ns is not None:
            d["active"] = self.active(now_ns)
        return d
