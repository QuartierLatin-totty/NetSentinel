"""`netsentinel suppress`: 誤検知の記録と抑止(Step 22)。**作る・終わらせるのは、ここだけ**(API・画面・検知器・対応からはできない)。

    netsentinel suppress add --detector D (--src IP | --dst IP | --kind K | --subject S)... [--for 30d] --reason "なぜ誤検知か"
    netsentinel suppress list [--all]            有効な規則(--all: 終わったものも)
    netsentinel suppress end ID                  規則を、いま終わらせる(記録は残る)

規則に当てはまるアラートは、出さずに捨てる(数だけ数える)。必ず期限がある(既定 30 日、最長 365 日)。
**捨てる方向にしか働かない**: 規則があっても、遮断が増えることはない。検知器ごと止めたいときは、設定の `enabled = false`。
動いているサービス(netsentinel run)には、最大 30 秒ほどで反映される。規則は、指定した項目がすべて一致したときだけ当てはまる(完全一致)。
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from collections.abc import Callable, Sequence

from netsentinel.api.routes import DETECTORS
from netsentinel.cli.live_render import safe_text
from netsentinel.cli.response import actor_name
from netsentinel.cli.service_cmd import EX_CONFIG, _add_config_arg, _fail, _load, fmt_time
from netsentinel.core.errors import ConfigError, NetSentinelError
from netsentinel.core.interfaces import Repository
from netsentinel.core.models import MAX_SUPPRESSION_REASON, MAX_SUPPRESSION_TTL_S, Suppression
from netsentinel.service.runner import build_repository

_NS = 1_000_000_000
_DUR = re.compile(r"^(\d+)([hd])$")
DEFAULT_TTL_S = 30 * 86_400
PREVIEW_DAYS = 7


def parse_ttl(text: str) -> int:
    m = _DUR.match(text.strip())
    if not m:
        raise argparse.ArgumentTypeError("期間は 12h / 30d のように(h = 時間、d = 日)")
    secs = int(m.group(1)) * (3600 if m.group(2) == "h" else 86_400)
    if not 3600 <= secs <= MAX_SUPPRESSION_TTL_S:
        raise argparse.ArgumentTypeError(f"期間は 1 時間〜{MAX_SUPPRESSION_TTL_S // 86_400} 日")
    return secs


def format_rule(r: Suppression, now_ns: int) -> str:
    cond = " ".join(f"{k}={safe_text(v, 80)}" for k, v in (("detector", r.detector), ("kind", r.kind), ("src", r.src), ("dst", r.dst), ("subject", r.subject)) if v)
    state = f"あと {max(0, (r.expires_ns - now_ns) // _NS // 3600)} 時間" if r.active(now_ns) else "終了"
    return f"{r.id}\t{state}\t{fmt_time(r.expires_ns)}\t{cond}\t{safe_text(r.actor, 40)}\t{safe_text(r.reason, 120)}"


def _open(args: argparse.Namespace, env: dict[str, str]) -> Repository:
    cfg = _load(args, env)
    repo = build_repository(cfg, env)
    if repo is None or cfg.storage.backend == "memory":
        raise ConfigError("[storage] backend が sqlite か postgres のときに使えます(規則は DB に置きます)")
    return repo


def main(argv: Sequence[str] | None = None, *, env: dict[str, str] | None = None, out=None, clock_ns: Callable[[], int] = time.time_ns,
         actor: Callable[[], str] = actor_name) -> int:
    out = out if out is not None else sys.stdout
    env = dict(os.environ) if env is None else env
    p = argparse.ArgumentParser(prog="netsentinel suppress", description="誤検知の記録と抑止(期限つき。捨てる方向にしか働かない)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("add", help="誤検知の規則を作る")
    _add_config_arg(sp)
    sp.add_argument("--detector", required=True, choices=DETECTORS)
    sp.add_argument("--kind", default="")
    sp.add_argument("--src", default="", help="アラートの src(IP アドレス)")
    sp.add_argument("--dst", default="", help="アラートの dst(IP アドレス)")
    sp.add_argument("--subject", default="", help="アラートの対象(ドメイン名・JA4 など)")
    sp.add_argument("--for", dest="ttl", type=parse_ttl, default=DEFAULT_TTL_S, metavar="12h|30d", help="有効な期間(既定 30d、最長 365d)")
    sp.add_argument("--reason", required=True, help=f"なぜ誤検知か({MAX_SUPPRESSION_REASON} 文字まで)。あとで見返すための記録")
    sp = sub.add_parser("list", help="規則の一覧")
    _add_config_arg(sp)
    sp.add_argument("--all", action="store_true", help="終わったものも")
    sp = sub.add_parser("end", help="規則を、いま終わらせる")
    _add_config_arg(sp)
    sp.add_argument("id", type=int)
    args = p.parse_args(argv)
    now = clock_ns()
    try:
        repo = _open(args, env)
        try:
            if repo.schema_version() < 7:
                return _fail("DB のスキーマが古いです。`netsentinel db migrate` を実行してください", EX_CONFIG)
            return _run(args, repo, out, now, actor())
        finally:
            repo.close()
    except (NetSentinelError, ValueError) as exc:
        return _fail(str(exc), EX_CONFIG if isinstance(exc, ConfigError) else 1)


def _run(args: argparse.Namespace, repo: Repository, out, now: int, who: str) -> int:
    if args.cmd == "add":
        if not args.reason.strip():
            return _fail("--reason(なぜ誤検知か)を書いてください", 2)
        rule = Suppression(0, now, now + args.ttl * _NS, args.detector, args.kind, args.src, args.dst, args.subject, args.reason.strip(), who)
        # 先に、過去の保存済みアラートのうち何件に当てはまるかを見せる(広すぎる規則に気づけるように)
        hits = sum(1 for a in repo.query_alerts(now - PREVIEW_DAYS * 86_400 * _NS, 10_000, detector=rule.detector) if rule.matches(a))
        rid = repo.add_suppression(rule)
        print(f"規則 {rid} を作りました(期限 {fmt_time(rule.expires_ns)})。サービスには、最大 30 秒ほどで反映されます", file=out)
        print(f"過去 {PREVIEW_DAYS} 日の保存済みアラートのうち {hits} 件に当てはまります(画面の順位・incident からは除かれます。保存したものは消しません)", file=out)
        return 0
    if args.cmd == "list":
        rows = repo.query_suppressions(now, active_only=not args.all)
        for r in rows:
            print(format_rule(r, now), file=out)
        if not rows:
            print("(規則はありません)", file=out)
        return 0
    if args.cmd == "end":
        if not repo.end_suppression(args.id, now):
            return _fail(f"有効な規則 {args.id} はありません", 1)
        print(f"規則 {args.id} を終わらせました(サービスには、最大 30 秒ほどで反映されます)", file=out)
        return 0
    raise AssertionError(args.cmd)
