"""`netsentinel response`: 対応(遮断)の確認・承認・手動操作。**承認はここだけ**(API・画面からはできない)。

    netsentinel response status                    モード・responder との接続・件数
    netsentinel response list [--status S]         記録の一覧(既定: 終わっていないもの + 直近 24 時間)
    netsentinel response show ID                   1 件の詳細と、その監査記録
    netsentinel response approve ID [ID...]        承認する(承認の時点で、安全判定をもう一度行う)
    netsentinel response reject ID [ID...]         却下する
    netsentinel response block ADDR --dir in|out   手動で遮断する(承認済みとして入る。期限つき)
    netsentinel response unblock ID                適用中の遮断を解除する
    netsentinel response audit                     監査記録
    netsentinel response check ADDR                そのアドレスが遮断できるか(保護されていないか)確かめる
    netsentinel response facts                     自動で保護している、この機器のアドレス・ゲートウェイ・DNS
    netsentinel response flush                     **緊急停止**: responder の遮断を、すべて外す(サービスが止まっていても使える)

承認・手動の遮断は、DB に「承認済み」と書くだけ。実際に nftables に入れるのは、動いているサービス(netsentinel run)が、数秒以内に行う。
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
import time
from collections.abc import Callable, Sequence

from netsentinel.cli.live_render import safe_text
from netsentinel.cli.service_cmd import EX_CONFIG, _add_config_arg, _fail, _load, fmt_time
from netsentinel.config import AppConfig
from netsentinel.core.errors import ConfigError, IpcError, NetSentinelError, ResponderError, StorageError
from netsentinel.core.interfaces import Repository
from netsentinel.core.models import ACTION_STATUSES, ACTIVE_STATUSES, ActionRecord
from netsentinel.response import actions
from netsentinel.response.actions import ActionError
from netsentinel.response.client import ResponderClient, ResponderLike
from netsentinel.response.safety import HostFacts, parse_networks, read_host_facts, refusal_reason
from netsentinel.service.runner import build_repository

_NS = 1_000_000_000
_SAFE_USER = re.compile(r"[^A-Za-z0-9_.@-]")


def actor_name() -> str:
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001 - ユーザー名が取れない環境
        user = f"uid{os.getuid()}"
    return "cli:" + _SAFE_USER.sub("?", user)[:40]


def format_action(a: ActionRecord, now_ns: int) -> str:
    left = ""
    if a.status == "applied" and a.expires_ns:
        left = f" あと {max(0, int((a.expires_ns - now_ns) / _NS))} 秒"
    extra = f"  [{safe_text(a.error, 120)}]" if a.error else ""
    return (f"{a.id}\t{fmt_time(a.created_ns)}\t{a.status}\t{a.direction}\t{safe_text(a.addr, 45)}\t{a.ttl_s}s{left}\t{a.source}\t"
            f"{safe_text(a.reason, 120)}{extra}")


def _open(args: argparse.Namespace, env: dict[str, str]) -> tuple[AppConfig, Repository]:
    cfg = _load(args, env)
    repo = build_repository(cfg, env)
    if repo is None or cfg.storage.backend == "memory":
        raise ConfigError("[storage] backend が sqlite か postgres のときに使えます(対応の記録は DB に置きます)")
    return cfg, repo


def main(argv: Sequence[str] | None = None, *, env: dict[str, str] | None = None, out=None, clock_ns: Callable[[], int] = time.time_ns,
         client_factory: Callable[[AppConfig], ResponderLike] | None = None, facts: Callable[[], HostFacts] = read_host_facts,
         actor: Callable[[], str] = actor_name) -> int:
    out = out if out is not None else sys.stdout
    env = dict(os.environ) if env is None else env
    p = argparse.ArgumentParser(prog="netsentinel response", description="対応(遮断)の確認・承認・手動操作")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name: str, help_: str) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_)
        _add_config_arg(sp)
        return sp

    add("status", "モード・responder との接続・件数")
    sp = add("list", "記録の一覧")
    sp.add_argument("--status", choices=ACTION_STATUSES, default=None)
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--all", action="store_true", help="終わったものも、期間を限らず")
    add("show", "1 件の詳細と監査記録").add_argument("id", type=int)
    add("approve", "承認する").add_argument("ids", type=int, nargs="+")
    add("reject", "却下する").add_argument("ids", type=int, nargs="+")
    sp = add("block", "手動で遮断する")
    sp.add_argument("addr")
    sp.add_argument("--dir", dest="direction", choices=("in", "out"), required=True, help="in: そのアドレスからの受信を捨てる / out: そのアドレスへの送信を捨てる")
    sp.add_argument("--ttl", type=int, default=None, help="遮断する秒数(省略 = 設定の ttl_s)")
    sp.add_argument("--reason", default="手動の遮断")
    add("unblock", "適用中の遮断を解除する").add_argument("id", type=int)
    sp = add("audit", "監査記録")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--action-id", type=int, default=None)
    add("check", "遮断できるアドレスか確かめる").add_argument("addr")
    add("facts", "自動で保護している、この機器のアドレス・ゲートウェイ・DNS")
    add("flush", "緊急停止: responder の遮断を、すべて外す")
    args = p.parse_args(argv)
    now = clock_ns()
    try:
        cfg = _load(args, env)
        protected = (*parse_networks(cfg.response.protect), *facts().protected())
        if args.cmd == "facts":
            f = facts()
            for label, items in (("この機器のアドレス", f.local), ("ゲートウェイ", f.gateways), ("DNS サーバ", f.dns)):
                print(f"{label}: {', '.join(items) or '(読み取れませんでした)'}", file=out)
            for prob in f.problems:
                print(f"注意: {safe_text(prob, 200)}", file=out)
            print(f"設定の protect: {', '.join(cfg.response.protect) or '(なし)'}", file=out)
            return 0
        if args.cmd == "check":
            why = refusal_reason(args.addr, protected)
            print("遮断できます" if why is None else f"遮断できません: {why}", file=out)
            return 0 if why is None else 1
        make_client = client_factory or (lambda c: ResponderClient(c.response.socket))
        if args.cmd == "flush":
            return _flush(args, env, cfg, make_client, out, now, actor())
        cfg, repo = _open(args, env)
        try:
            if repo.schema_version() < 3:
                return _fail("DB のスキーマが古いです。`netsentinel db migrate` を実行してください", EX_CONFIG)
            return _run(args, cfg, repo, facts(), make_client, out, now, actor())
        finally:
            repo.close()
    except ConfigError as exc:
        return _fail(f"設定エラー: {exc}", EX_CONFIG)
    except ActionError as exc:
        return _fail(f"できません: {exc}", 1)
    except StorageError as exc:
        return _fail(f"保存先のエラー: {exc}", EX_CONFIG if not exc.retryable else 1)
    except NetSentinelError as exc:
        return _fail(f"エラー: {exc}", 1)
    except ValueError as exc:
        return _fail(f"引数の誤り: {exc}", 2)


def _run(args: argparse.Namespace, cfg: AppConfig, repo: Repository, facts: HostFacts, make_client: Callable[[AppConfig], ResponderLike],
         out, now: int, who: str) -> int:
    rc = cfg.response
    if args.cmd == "status":
        counts = {s: len(repo.query_actions([s], limit=10_000)) for s in ("pending", "approved", "applied", "failed", "removing")}
        print(f"モード: {rc.mode}  ttl: {rc.ttl_s}s  上限: 同時 {rc.max_active} / 毎時 {rc.max_per_hour}", file=out)
        print("件数: " + " / ".join(f"{k} {v}" for k, v in counts.items()), file=out)
        if rc.mode in ("approve", "auto"):
            client = make_client(cfg)
            try:
                st = client.status()
                print(f"responder: 接続できます({st.get('backend')}、遮断 {st.get('entries')} / 上限 {st.get('max_entries')}、期限の上限 {st.get('max_ttl_s')}s)", file=out)
            except (IpcError, ResponderError) as exc:
                print(f"responder: 届きません({safe_text(str(exc), 200)})", file=out)
            finally:
                client.close()
        return 0
    if args.cmd == "list":
        if args.status:
            rows = repo.query_actions([args.status], args.limit)
        elif args.all:
            rows = repo.query_actions(None, args.limit)
        else:
            live = repo.query_actions(ACTIVE_STATUSES, args.limit)
            recent = repo.query_actions(None, args.limit, since_ns=now - 86400 * _NS)
            rows = sorted({a.id: a for a in (*live, *recent)}.values(), key=lambda a: (a.created_ns, a.id), reverse=True)[: args.limit]
        for a in rows:
            print(format_action(a, now), file=out)
        return 0
    if args.cmd == "show":
        a = repo.get_action(args.id)
        if a is None:
            return _fail(f"対応 {args.id} はありません", 1)
        print(format_action(a, now), file=out)
        for e in reversed(repo.query_audit(0, 100, action_id=a.id)):
            print(f"  {fmt_time(e.ts_ns)}  {e.event}  {safe_text(e.actor, 40)}  {safe_text(str(e.detail), 200)}", file=out)
        return 0
    if args.cmd in ("approve", "reject"):
        bad = 0
        for i in args.ids:
            try:
                a = actions.approve(repo, rc, facts, i, who, now) if args.cmd == "approve" else actions.reject(repo, i, who, now)
                print(f"{i}: {a.status}", file=out)
            except ActionError as exc:
                bad += 1
                print(f"{i}: できません: {exc}", file=sys.stderr)
        if args.cmd == "approve" and bad < len(args.ids) and rc.mode not in ("approve", "auto"):
            print(f"注意: response.mode が {rc.mode} のため、承認しても適用されません", file=sys.stderr)
        return 1 if bad else 0
    if args.cmd == "block":
        a = actions.manual_block(repo, rc, facts, args.direction, args.addr, args.ttl or rc.ttl_s, args.reason, who, now)
        print(f"{a.id}: {a.status}(サービスが、まもなく適用します)", file=out)
        return 0
    if args.cmd == "unblock":
        a = actions.request_unblock(repo, args.id, who, now)
        print(f"{a.id}: {a.status}(サービスが、まもなく解除します)", file=out)
        return 0
    if args.cmd == "audit":
        for e in repo.query_audit(0, args.limit, action_id=args.action_id):
            print(f"{fmt_time(e.ts_ns)}\t{e.action_id}\t{e.event}\t{safe_text(e.actor, 40)}\t{safe_text(str(e.detail), 200)}", file=out)
        return 0
    raise AssertionError(args.cmd)


def _flush(args: argparse.Namespace, env: dict[str, str], cfg: AppConfig, make_client: Callable[[AppConfig], ResponderLike], out, now: int,
           who: str) -> int:
    """responder の遮断を、すべて外す。DB が読めなくても、responder が動いていれば実行する(緊急停止は、他に依存しない)。"""
    client = make_client(cfg)
    try:
        n = client.flush()
    except (IpcError, ResponderError) as exc:
        return _fail(f"responder に頼めませんでした: {exc}\n  最後の手段: sudo nft delete table inet netsentinel", 1)
    finally:
        client.close()
    print(f"responder の遮断を {n} 件外しました", file=out)
    try:
        repo = build_repository(cfg, env)
        if repo is not None and cfg.storage.backend != "memory":
            try:
                if repo.schema_version() >= 3:
                    for a in repo.query_actions(["applied", "removing", "approved"], limit=10_000):
                        if a.status == "approved":
                            repo.update_action(a.id, ["approved"], "rejected", now, actor=who, error="緊急停止(flush)で却下")
                        elif repo.update_action(a.id, [a.status], "removed", now, actor=who):
                            pass
                    actions.record(repo, now, "flush", 0, who, removed=n)
            finally:
                repo.close()
    except NetSentinelError as exc:
        print(f"注意: DB の記録は更新できませんでした({safe_text(str(exc), 200)})。遮断は外れています", file=sys.stderr)
    return 0
