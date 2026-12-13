"""対応(Step 14)の設定。既定は `mode = "off"`(何もしない)。**自分の機器だけ**を守る(専守防衛): 遮断するのは、この機器の nftables の中だけ。

モード
  off      何もしない(responder にも接続しない)。
  dry_run  「こう対応する」という提案を記録するだけ(nftables には触らない)。まずここで、提案の中身と数を見て、調整する。
  approve  提案を記録し、`netsentinel response approve <ID>` で人が承認したものだけを適用する。
  auto     ルールに当てはまったものを、承認なしで適用する(同じ安全装置: 保護対象・上限・期限・監査は変わらない)。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

MODES = ("off", "dry_run", "approve", "auto")
MAX_TTL_S = 7 * 86400
SOCKET_DEFAULT = "/run/netsentinel-responder/responder.sock"


@dataclass(frozen=True, slots=True)
class RuleConfig:
    """検知器ごとの対応ルール。min_severity: これ以上の重大度(1 LOW / 2 MEDIUM / 3 HIGH)のアラートだけが対象。ttl_s = 0 は全体の既定。"""

    enabled: bool = True
    min_severity: int = 2
    ttl_s: int = 0

    def __post_init__(self) -> None:
        if not 1 <= self.min_severity <= 3:
            raise ValueError("min_severity は 1〜3")
        if self.ttl_s != 0 and not 60 <= self.ttl_s <= MAX_TTL_S:
            raise ValueError("ttl_s は 0(全体の既定)か、60 秒〜7 日")


def _port_scan_rule() -> RuleConfig:
    return RuleConfig(True, 3, 0)


@dataclass(frozen=True, slots=True)
class ResponseConfig:
    mode: str = "off"
    socket: str = SOCKET_DEFAULT  # responder(CAP_NET_ADMIN を持つ別プロセス)の待ち受けソケット
    ttl_s: int = 3600  # 遮断する時間(秒)。永続の遮断は、仕組みとして無い
    pending_timeout_s: int = 3600  # 承認待ちのまま、この秒数たった提案は期限切れにする
    max_active: int = 256  # 同時に有効な遮断の上限(超えた提案は却下して記録する)
    max_per_hour: int = 60  # 1 時間に増やせる遮断の上限
    protect: tuple[str, ...] = ()  # 絶対に遮断しないアドレス / ネットワーク(自分・ゲートウェイ・DNS は、自動で加わる)
    port_scan: RuleConfig = field(default_factory=_port_scan_rule)
    bad_ip: RuleConfig = field(default_factory=RuleConfig)
    beacon: RuleConfig = field(default_factory=RuleConfig)

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"mode は {MODES} のいずれか: {self.mode!r}")
        if not self.socket or "\x00" in self.socket or not self.socket.startswith("/") or len(self.socket) > 100:
            raise ValueError("socket は、100 文字以内の絶対パス")
        if not 60 <= self.ttl_s <= MAX_TTL_S:
            raise ValueError("ttl_s は 60 秒〜7 日")
        if not 60 <= self.pending_timeout_s <= MAX_TTL_S:
            raise ValueError("pending_timeout_s は 60 秒〜7 日")
        if not 1 <= self.max_active <= 4096:
            raise ValueError("max_active は 1〜4096")
        if not 1 <= self.max_per_hour <= 100_000:
            raise ValueError("max_per_hour は 1〜100000")
        for item in self.protect:
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError as exc:
                raise ValueError(f"protect に IP アドレス / CIDR として読めない値があります: {item!r}") from exc

    def rule(self, detector: str) -> RuleConfig | None:
        return {"port_scan": self.port_scan, "bad_ip": self.bad_ip, "beacon": self.beacon}.get(detector)

    def ttl_for(self, detector: str) -> int:
        rule = self.rule(detector)
        return rule.ttl_s if rule is not None and rule.ttl_s else self.ttl_s
