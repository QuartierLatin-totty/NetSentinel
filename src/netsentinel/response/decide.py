"""アラート → 遮断の提案(純粋な関数。時刻・DB・ソケットを知らない)。

方針(専守防衛): **この機器を狙う通信 / この機器が出している通信**だけが対象。
  port_scan  この機器が狙われている(宛先が自分、または全体を探索する外部の送信元): 送信元からの受信(in)を遮断。
  bad_ip     悪性 IP の一覧にある相手との通信: outbound は相手への送信(out)、inbound は相手からの受信(in)、向き不明は両方。
  beacon     この機器から外部への規則的な接続(アドレスごとの tcp / udp だけ。名前ごとの tcp_sni は対象外): 相手への送信(out)を遮断。
  syn_flood / dns   **自動対応しない**。送信元を偽れる(偽った送信元を遮断すると、無関係な第三者や正規の相手を巻き込む)・自分が出している通信ではない。
"""

from __future__ import annotations

from dataclasses import dataclass

from netsentinel.core.models import Alert
from netsentinel.core.models.response import clip, normalize_addr
from netsentinel.response.config import ResponseConfig

SKIP_NO_RULE = "no_rule"  # この検知器には、自動対応の仕組みを作っていない
SKIP_DISABLED = "disabled"
SKIP_SEVERITY = "below_severity"
SKIP_NOT_OURS = "not_ours"  # この機器が関わらない通信(他の機器どうしの通信が見えているだけ)
SKIP_SELF = "self"
SKIP_BAD_ALERT = "bad_alert"


@dataclass(frozen=True, slots=True)
class Proposal:
    direction: str
    addr: str
    ttl_s: int
    reason: str


@dataclass(frozen=True, slots=True)
class Decision:
    proposals: tuple[Proposal, ...] = ()
    skip: str = ""  # 提案が無いときの理由(SKIP_*)


def _norm(text: object) -> str | None:
    if not isinstance(text, str) or not text:
        return None
    try:
        return normalize_addr(text)
    except ValueError:
        return None


def decide(alert: Alert, cfg: ResponseConfig, local: frozenset[str]) -> Decision:
    rule = cfg.rule(alert.detector)
    if rule is None:
        return Decision(skip=SKIP_NO_RULE)
    if not rule.enabled:
        return Decision(skip=SKIP_DISABLED)
    if int(alert.severity) < rule.min_severity:
        return Decision(skip=SKIP_SEVERITY)
    ttl = cfg.ttl_for(alert.detector)
    src, dst = _norm(alert.src), _norm(alert.dst)
    why = clip(f"{alert.detector}/{alert.kind}: {alert.message}", 200)

    def make(direction: str, addr: str) -> Proposal:
        return Proposal(direction, addr, ttl, why)

    if alert.detector == "port_scan":
        if src is None:
            return Decision(skip=SKIP_BAD_ALERT)
        if src in local:
            return Decision(skip=SKIP_SELF)
        if alert.dst:
            if dst is None:
                return Decision(skip=SKIP_BAD_ALERT)
            targeted = dst in local  # 特定の相手を狙うスキャン: その相手が自分のときだけ
        else:
            targeted = alert.details.get("direction") == "inbound"  # 全体を探索する外部の送信元(この機器のインターフェースで見えている)
        return Decision((make("in", src),)) if targeted else Decision(skip=SKIP_NOT_OURS)

    if alert.detector == "bad_ip":
        listed = _norm(alert.details.get("listed"))
        if listed is None or listed not in (src, dst):
            return Decision(skip=SKIP_BAD_ALERT)
        other = dst if listed == src else src
        if listed in local:
            return Decision(skip=SKIP_SELF)
        if other is None or other not in local:
            return Decision(skip=SKIP_NOT_OURS)
        if alert.kind == "outbound":
            return Decision((make("out", listed),))
        if alert.kind == "inbound":
            return Decision((make("in", listed),))
        if alert.kind == "contact":
            return Decision((make("in", listed), make("out", listed)))
        return Decision(skip=SKIP_BAD_ALERT)

    if alert.detector == "beacon":
        if alert.kind == "tcp_sni":
            return Decision(skip=SKIP_NO_RULE)  # 名前(SNI)ごとの検知(tcp_sni)は、相手のアドレスが 1 つに決まらない。遮断の提案には結び付けない
        if src is None or dst is None:
            return Decision(skip=SKIP_BAD_ALERT)
        if src not in local:
            return Decision(skip=SKIP_NOT_OURS)
        if dst in local:
            return Decision(skip=SKIP_SELF)
        return Decision((make("out", dst),))

    return Decision(skip=SKIP_NO_RULE)
