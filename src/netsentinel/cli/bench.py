"""`netsentinel bench`: 合成トラフィックで、解析パイプラインの速さ・メモリ・保存則を測る。

    netsentinel bench                       全シナリオを 30 万フレームずつ(各シナリオを別プロセスで)
    netsentinel bench -s syn_flood -n 2000000 --max-flows 50000
    netsentinel bench --json                機械可読(CI や記録用)

終了コード: 0 全部合格 / 1 どれかが不合格 / 2 使い方の誤り
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import subprocess
import sys

from netsentinel.config.profiles import PROFILES, profile_config
from netsentinel.flow import FlowConfig
from netsentinel.loadtest.bench import BenchResult, run_scenario
from netsentinel.loadtest.scenarios import SCENARIOS
from netsentinel.loadtest.service_bench import run_service_scenario


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netsentinel bench", description="合成トラフィックで解析の速さとメモリを測る")
    p.add_argument("-s", "--scenario", default="all", help=f"all または {','.join(SCENARIOS)}(カンマ区切り)")
    p.add_argument("-n", "--frames", type=int, default=300_000, help="シナリオごとに流すフレーム数")
    p.add_argument("--pps", type=int, default=2000, help="仮想時間の速さ(パケット時刻の進み方。実際の速さではない。小さいほど、期限切れなど「時間で起きること」が多く起きる)")
    p.add_argument("--max-flows", type=int, default=None, help="フロー表の上限(既定はプロファイルの値。普通は 100000)")
    p.add_argument("--max-unanswered", type=int, default=None, help="応答なしフローの上限(既定はプロファイルの値。普通は 50000)")
    p.add_argument("--profile", choices=PROFILES, default="default", help="設定のプロファイル(small = 小型機向け。docs/performance.md 3.12)")
    p.add_argument("--service", action="store_true", help="解析だけでなく、本物の Service(SQLite への保存・履歴・API つき)に流して測る。常駐サービスの RSS に近い値になる")
    p.add_argument("--max-rss-mb", type=float, default=None, help="RSS のピークの許容(MB。流し始めからの増加ではなく、プロセス全体の値)。超えると不合格")
    p.add_argument("--max-rss-growth-mb", type=float, default=200.0, help="流し始めからの RSS 増加の許容(MB)")
    p.add_argument("--max-rss-drift-mb", type=float, default=30.0, help="後半で RSS がさらに増えてよい量(MB)。超えるとリークの疑い")
    p.add_argument("--no-detect", action="store_true", help="検知(Step 13)を外して測る(既定は本番と同じ、検知あり。差が検知のコスト)")
    p.add_argument("--no-ja4", action="store_true", help="JA4 の検知(Step 20。JA4 の計算・記録・検知器)だけを外して測る(差が JA4 のコスト。TLS の抽出は残る)")
    p.add_argument("--no-dns21", action="store_true", help="Step 21 の DNS の検知(dns_domain・dns_server)だけを外して測る(差がそのコスト。bad_name は一覧が空なら作られない)")
    p.add_argument("--no-tls", action="store_true", help="TLS の ClientHello の抽出(Step 19)だけを外して測る(差が TLS のコスト)")
    p.add_argument("--json", action="store_true", help="結果を JSON(1 行 1 シナリオ)で出す")
    p.add_argument("--no-isolate", action="store_true", help="同じプロセスで続けて実行する(RSS の測定が前のシナリオに影響される)")
    p.add_argument("--_child", action="store_true", help=argparse.SUPPRESS)
    return p


def _run(args: argparse.Namespace, name: str) -> BenchResult:
    base = profile_config(args.profile)
    if args.service:
        flow = base.flow
        if args.max_flows is not None or args.max_unanswered is not None:
            mf = args.max_flows if args.max_flows is not None else flow.max_flows
            flow = dataclasses.replace(flow, max_flows=mf, max_unanswered=min(args.max_unanswered if args.max_unanswered is not None else flow.max_unanswered, mf))
        base = dataclasses.replace(base, flow=flow, detect=dataclasses.replace(base.detect, enabled=not args.no_detect))
        return run_service_scenario(name, args.frames, pps=args.pps, base=base, max_rss_growth_mb=args.max_rss_growth_mb,
                                    max_rss_drift_mb=args.max_rss_drift_mb, max_rss_mb=args.max_rss_mb)
    mf = args.max_flows if args.max_flows is not None else base.flow.max_flows
    mu = args.max_unanswered if args.max_unanswered is not None else base.flow.max_unanswered
    fcfg = FlowConfig(max_flows=mf, max_unanswered=min(mu, mf))
    return run_scenario(name, args.frames, pps=args.pps, flow_config=fcfg, profile=base,
                        max_rss_growth_mb=args.max_rss_growth_mb, max_rss_drift_mb=args.max_rss_drift_mb, max_rss_mb=args.max_rss_mb,
                        detect=not args.no_detect, tls=not args.no_tls, ja4=not args.no_ja4, dns21=not args.no_dns21)


def _result_from_dict(d: dict[str, object]) -> BenchResult:
    fields = {k: v for k, v in d.items() if k not in ("pps", "ok")}
    return BenchResult(**fields)  # type: ignore[arg-type]


def _run_isolated(args: argparse.Namespace, name: str) -> BenchResult:
    cmd = [sys.executable, "-m", "netsentinel.cli.bench", "--_child", "-s", name, "-n", str(args.frames), "--pps", str(args.pps),
           "--profile", args.profile,
           "--max-rss-growth-mb", str(args.max_rss_growth_mb), "--max-rss-drift-mb", str(args.max_rss_drift_mb), "--json",
           *(["--max-flows", str(args.max_flows)] if args.max_flows is not None else []),
           *(["--max-unanswered", str(args.max_unanswered)] if args.max_unanswered is not None else []),
           *(["--max-rss-mb", str(args.max_rss_mb)] if args.max_rss_mb is not None else []),
           *(["--service"] if args.service else []),
           *(["--no-detect"] if args.no_detect else []), *(["--no-tls"] if args.no_tls else []), *(["--no-ja4"] if args.no_ja4 else []), *(["--no-dns21"] if args.no_dns21 else [])]
    out = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
    lines = [ln for ln in out.stdout.splitlines() if ln.startswith("{")]
    if out.returncode not in (0, 1) or not lines:
        raise RuntimeError(f"シナリオ {name} の子プロセスが失敗しました(終了コード {out.returncode}): {out.stderr.strip()[-300:]}")
    return _result_from_dict(json.loads(lines[-1]))


def format_table(results: list[BenchResult]) -> str:
    head = f"{'シナリオ':<10} {'解析 pps':>10} {'RSS増(MB)':>9} {'RSS最大':>7} {'後半増':>6} {'フロー最大':>9} {'応答なし最大':>11} {'追い出し':>9}  判定"
    rows = [head, "-" * len(head)]
    for r in results:
        rows.append(f"{r.scenario:<10} {r.pps:>10,.0f} {r.rss_growth_mb:>9.1f} {r.rss_peak_mb:>7.0f} {r.rss_drift_mb:>6.1f} {r.flows_peak:>9,} "
                    f"{r.unanswered_peak:>11,} {r.evicted:>9,}  {'OK' if r.ok else 'NG'}")
        rows.extend(f"    ! {p}" for p in r.problems)
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    names = list(SCENARIOS) if args.scenario == "all" else [n.strip() for n in args.scenario.split(",") if n.strip()]
    unknown = [n for n in names if n not in SCENARIOS]
    if not names or unknown or args.frames < 1 or (args.max_flows is not None and args.max_flows < 1) or (args.max_unanswered is not None and args.max_unanswered < 1) or args.pps < 1:
        print(f"エラー: 引数が不正です(不明なシナリオ: {unknown or '-'}、frames/pps/max-flows は 1 以上)", file=sys.stderr)
        return 2
    results: list[BenchResult] = []
    for name in names:
        try:
            res = _run(args, name) if (args._child or args.no_isolate) else _run_isolated(args, name)
        except RuntimeError as exc:
            print(f"エラー: {exc}", file=sys.stderr)
            return 1
        results.append(res)
        if args.json:
            print(json.dumps(res.to_dict(), ensure_ascii=False), flush=True)
    if not args.json:
        print(format_table(results))
    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
