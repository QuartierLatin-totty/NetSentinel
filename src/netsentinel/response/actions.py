"""対応の記録に対する操作(提案の作成以外): 承認・却下・手動の遮断・解除の依頼。core のサービスと CLI が、同じ関数を使う。

* 状態の変更は、すべて compare-and-set(いまの状態が期待どおりのときだけ変える)。サービスと CLI が同時に動いても、二重に適用されない。
* 変更のたびに、監査記録(DB と、ログの JSON 1 行)を残す。
* 手動の遮断も、自動と同じ安全装置(保護アドレス・件数の上限・重複)を通る。
"""

from __future__ import annotations

import json
import logging
from typing import Any

from netsentinel.core.interfaces import Repository
from netsentinel.core.models import ACTIVE_STATUSES, ActionRecord, AuditEntry
from netsentinel.core.models.response import clip, normalize_addr
from netsentinel.response.config import ResponseConfig
from netsentinel.response.safety import HostFacts, IPNetwork, parse_networks, refusal_reason

audit_log = logging.getLogger("netsentinel.response.audit")
NS = 1_000_000_000
HOUR_NS = 3600 * NS
COUNTED_PER_HOUR = ("pending", "approved", "applied", "removing", "removed", "expired", "failed", "dry_run")


class ActionError(Exception):
    """操作を受け付けられない(理由を、そのまま利用者に見せる)。"""


def record(repo: Repository, ts_ns: int, event: str, action_id: int = 0, actor: str = "", **detail: Any) -> None:
    """監査記録を DB に追記し、ログにも 1 行出す。DB に書けなくても、ログには残す(呼び出し元は止めない)。"""
    entry = AuditEntry(ts_ns, event, action_id, actor, detail)
    audit_log.info(json.dumps({"ts_ns": ts_ns, "event": event, "action_id": action_id, "actor": actor, **detail}, ensure_ascii=False, sort_keys=True, default=str))
    try:
        repo.add_audit(entry)
    except Exception:  # noqa: BLE001 - 監査の書き込み失敗で、遮断・解除の処理を止めない(ログには残っている)
        logging.getLogger(__name__).exception("監査記録を DB に書けませんでした")


def _get(repo: Repository, action_id: int) -> ActionRecord:
    a = repo.get_action(action_id)
    if a is None:
        raise ActionError(f"対応 {action_id} はありません")
    return a


def approve(repo: Repository, cfg: ResponseConfig, facts: HostFacts, action_id: int, actor: str, now_ns: int) -> ActionRecord:
    """pending / failed の対応を承認する(承認後は、サービスが適用する)。承認の時点で、安全判定を、もう一度行う。"""
    a = _get(repo, action_id)
    if a.status not in ("pending", "failed"):
        raise ActionError(f"対応 {action_id} は {a.status} です(承認できるのは pending / failed)")
    if a.status == "pending" and now_ns - a.created_ns > cfg.pending_timeout_s * NS:
        repo.update_action(action_id, ["pending"], "expired", now_ns, actor="manager")
        record(repo, now_ns, "pending_expired", action_id, "manager")
        raise ActionError(f"対応 {action_id} は、承認待ちの期限({cfg.pending_timeout_s} 秒)を過ぎていました")
    why = refusal_reason(a.addr, (*_protect(cfg), *facts.protected()))
    if why is not None:
        repo.update_action(action_id, [a.status], "rejected", now_ns, actor=actor, error=clip(why))
        record(repo, now_ns, "refused", action_id, actor, reason=why, stage="approve")
        raise ActionError(f"承認できません: {why}")
    if not repo.update_action(action_id, [a.status], "approved", now_ns, actor=actor, error=""):
        raise ActionError(f"対応 {action_id} の状態が、同時に変わりました。もう一度確かめてください")
    record(repo, now_ns, "approved", action_id, actor)
    return _get(repo, action_id)


def reject(repo: Repository, action_id: int, actor: str, now_ns: int) -> ActionRecord:
    a = _get(repo, action_id)
    if a.status not in ("pending", "approved", "failed"):
        raise ActionError(f"対応 {action_id} は {a.status} です(却下できるのは pending / approved / failed。適用済みは unblock)")
    if not repo.update_action(action_id, [a.status], "rejected", now_ns, actor=actor):
        raise ActionError(f"対応 {action_id} の状態が、同時に変わりました。もう一度確かめてください")
    record(repo, now_ns, "rejected", action_id, actor)
    return _get(repo, action_id)


def request_unblock(repo: Repository, action_id: int, actor: str, now_ns: int) -> ActionRecord:
    """適用済みの遮断を、解除する(サービスが、次の周期で responder に頼む)。"""
    a = _get(repo, action_id)
    if a.status != "applied":
        raise ActionError(f"対応 {action_id} は {a.status} です(解除できるのは applied)")
    if not repo.update_action(action_id, ["applied"], "removing", now_ns, actor=actor):
        raise ActionError(f"対応 {action_id} の状態が、同時に変わりました。もう一度確かめてください")
    record(repo, now_ns, "unblock_requested", action_id, actor)
    return _get(repo, action_id)


def _protect(cfg: ResponseConfig) -> tuple[IPNetwork, ...]:
    return parse_networks(cfg.protect)


def manual_block(repo: Repository, cfg: ResponseConfig, facts: HostFacts, direction: str, addr: str, ttl_s: int, reason: str, actor: str,
                 now_ns: int) -> ActionRecord:
    """利用者が明示した遮断。承認済み(approved)として入れる(自分で頼んだので、承認は要らない)。"""
    if cfg.mode not in ("approve", "auto"):
        raise ActionError(f"response.mode が {cfg.mode} のため、遮断は適用されません(approve か auto にしてください)")
    try:
        norm = normalize_addr(addr)
    except ValueError as exc:
        raise ActionError(str(exc)) from None
    why = refusal_reason(norm, (*_protect(cfg), *facts.protected()))
    if why is not None:
        record(repo, now_ns, "refused", 0, actor, addr=norm, direction=direction, reason=why, stage="manual")
        raise ActionError(f"遮断できません: {why}")
    if not 60 <= ttl_s <= 7 * 86400:
        raise ActionError("ttl_s は 60 秒〜7 日(responder の上限は、さらに小さいことがあります)")
    if direction not in ("in", "out"):
        raise ActionError("direction は in か out")
    active = repo.query_actions(ACTIVE_STATUSES, limit=cfg.max_active)
    if any(x.direction == direction and x.addr == norm for x in active):
        raise ActionError(f"{direction} {norm} は、すでに対応が進行中です")
    if len(active) >= cfg.max_active:
        raise ActionError(f"同時に有効な遮断の上限({cfg.max_active})に達しています")
    if len(repo.query_actions(COUNTED_PER_HOUR, since_ns=now_ns - HOUR_NS, limit=cfg.max_per_hour)) >= cfg.max_per_hour:
        raise ActionError(f"1 時間あたりの上限({cfg.max_per_hour})に達しています")
    rec = ActionRecord(0, now_ns, now_ns, "approved", direction, norm, ttl_s, 0, "manual", "", "", 0, 0, clip(reason or "手動の遮断"), actor, "")
    aid = repo.insert_action(rec)
    record(repo, now_ns, "proposed", aid, actor, source="manual", direction=direction, addr=norm, ttl_s=ttl_s, reason=rec.reason)
    return _get(repo, aid)
