"""対応(Step 14)の記録の型。core(判断・承認・保存)と responder(nftables を触る特権プロセス)が、どちらも使う共通の形。

* 対応は「1 つのアドレスを、ある向きで、一定時間だけ遮断する」ことだけ(範囲指定・ポート指定・永続遮断は、仕組みとして持たない)。
* すべての対応に理由と記録(監査)が残る。対応の状態は下の `ACTION_STATUSES` のとおりにしか動かない(`ALLOWED_TRANSITIONS`)。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

DIRECTIONS = ("in", "out")  # in: そのアドレスからの受信(input)を捨てる / out: そのアドレスへの送信(output)を捨てる

ACTION_STATUSES = ("pending", "approved", "rejected", "expired", "applied", "failed", "removing", "removed", "dry_run")
# 終わった状態(保存期間を過ぎたら消せる)。failed は人が approve し直せば再試行できるが、放置されたものは古くなれば消す。
TERMINAL_STATUSES = ("rejected", "expired", "removed", "failed", "dry_run")
ACTIVE_STATUSES = ("pending", "approved", "applied", "removing")  # まだ終わっていない(重複判定・上限の数え方に使う)

ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "pending": ("approved", "rejected", "expired"),
    "approved": ("applied", "failed", "rejected"),
    "applied": ("removing", "expired", "removed"),
    "removing": ("removed", "failed"),
    "failed": ("approved", "rejected"),
    "rejected": (),
    "expired": (),
    "removed": (),
    "dry_run": (),
}

SOURCES = ("alert", "manual")
MAX_TEXT = 500  # reason / error / actor の長さの上限(DB・API・UI が、巨大な文字列で膨らまないように)


def normalize_addr(text: str) -> str:
    """単一の IP アドレスを正規形の文字列にする。範囲(CIDR)・ゾーン ID・空白入りは不可。IPv4 射影(::ffff:a.b.c.d)は IPv4 にする。"""
    if not isinstance(text, str) or not text or text != text.strip() or "/" in text or "%" in text:
        raise ValueError(f"単一の IP アドレスとして読めません: {text!r}")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError(f"IP アドレスとして読めません: {text!r}") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def clip(text: str, limit: int = MAX_TEXT) -> str:
    text = str(text).replace("\x00", "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


@dataclass(frozen=True, slots=True)
class ActionRecord:
    """1 件の対応(遮断)。id は保存時に決まる(0 = 未保存)。時刻はすべて UNIX ナノ秒。"""

    id: int
    created_ns: int
    updated_ns: int
    status: str
    direction: str
    addr: str
    ttl_s: int  # 遮断する秒数(適用した時刻から数える)
    expires_ns: int = 0  # 適用したときに決まる(0 = まだ適用していない)
    source: str = "alert"
    detector: str = ""
    kind: str = ""
    severity: int = 0
    alert_ts_ns: int = 0
    reason: str = ""
    actor: str = ""  # 最後に状態を変えた主体("auto" / "cli:<ユーザー名>" / "manager" など)
    error: str = ""

    def __post_init__(self) -> None:
        if self.status not in ACTION_STATUSES:
            raise ValueError(f"status が不正です: {self.status!r}")
        if self.direction not in DIRECTIONS:
            raise ValueError(f"direction が不正です: {self.direction!r}")
        if self.source not in SOURCES:
            raise ValueError(f"source が不正です: {self.source!r}")
        if normalize_addr(self.addr) != self.addr:
            raise ValueError(f"addr は正規形の単一アドレスにしてください: {self.addr!r}")
        if not 1 <= self.ttl_s <= 7 * 86400:
            raise ValueError("ttl_s は 1 秒〜7 日")

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "created_ns": self.created_ns, "updated_ns": self.updated_ns, "status": self.status,
                "direction": self.direction, "addr": self.addr, "ttl_s": self.ttl_s, "expires_ns": self.expires_ns,
                "source": self.source, "detector": self.detector, "kind": self.kind, "severity": self.severity,
                "alert_ts_ns": self.alert_ts_ns, "reason": self.reason, "actor": self.actor, "error": self.error}


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """監査記録(追記だけ。書き換え・個別削除はしない。保存期間を過ぎたものだけがまとめて消える)。"""

    ts_ns: int
    event: str  # "proposed" "approved" "rejected" "applied" "apply_failed" "removed" "expired" "dry_run" "refused" など
    action_id: int = 0  # 0 = 特定の対応に属さない(flush など)
    actor: str = ""
    detail: dict[str, Any] = field(default_factory=dict)
    id: int = 0  # 保存時に決まる

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "ts_ns": self.ts_ns, "action_id": self.action_id, "event": self.event, "actor": self.actor, "detail": self.detail}
