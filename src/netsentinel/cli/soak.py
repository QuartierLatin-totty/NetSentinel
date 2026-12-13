"""`netsentinel soak`: 稼働中のサービスを長時間観測して、メモリ・fd・取りこぼしの傾向を判定する。

    # 別の端末でサービスを動かしておく(`netsentinel run -c netsentinel.toml`)
    netsentinel soak --token-file /etc/netsentinel/api.token --duration 6h --csv soak.csv
    netsentinel soak --analyze soak.csv          # 記録済みの CSV だけ判定する(Ctrl-C で止めたあとにも)

終了コード: 0 合格 / 1 不合格 / 2 使い方の誤り / 3 最初から API に接続できない
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from netsentinel.loadtest.soak import Sample, SoakCriteria, analyze, http_fetcher, read_csv, run_soak

_D = SoakCriteria()  # 既定値(slots のデータクラスは、クラスから既定値を読めない)
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(text: str, *, allow_zero: bool = False) -> float:
    """"90" / "90s" / "15m" / "6h" / "2d" → 秒。allow_zero=False なら 0 は不可。"""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd]?)", text.strip().lower())
    if not m:
        raise ValueError(f"期間の形式が不正です: {text!r}(例: 90s, 15m, 6h, 2d)")
    value = float(m.group(1)) * _UNITS[m.group(2) or "s"]
    if value < 0 or (value == 0 and not allow_zero):
        raise ValueError("期間は正の値にしてください")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netsentinel soak", description="稼働中のサービスを長時間観測して判定する")
    p.add_argument("--url", default="http://127.0.0.1:8765", help="API の URL(既定 http://127.0.0.1:8765)")
    p.add_argument("--token-file", type=Path, default=None, help="API トークンのファイル(または環境変数 NETSENTINEL_API_TOKEN)")
    p.add_argument("--duration", default="1h", help="観測する長さ(例 90s, 15m, 6h, 2d。既定 1h)")
    p.add_argument("--interval", default="10s", help="記録の間隔(既定 10s)")
    p.add_argument("--csv", type=Path, default=None, help="記録の CSV の出力先")
    p.add_argument("--analyze", type=Path, default=None, metavar="CSV", help="観測せず、記録済みの CSV を判定する")
    p.add_argument("--warmup", default="10m", help="増え方の判定に使わない最初の時間(既定 10m)")
    p.add_argument("--max-rss-slope", type=float, default=_D.max_rss_slope_mb_per_h, help="RSS の増加の許容(MB/時間)")
    p.add_argument("--max-rss-growth", type=float, default=_D.max_rss_growth_mb, help="暖機後の RSS 増加の許容(MB)")
    p.add_argument("--max-drop-ratio", type=float, default=_D.max_drop_ratio, help="取りこぼしの許容率")
    p.add_argument("-q", "--quiet", action="store_true", help="記録の途中経過を表示しない")
    return p


def _line(s: Sample) -> str:
    return (f"{s.elapsed_s:>8.0f}s  RSS {s.rss_mb if s.rss_mb is not None else '-':>7} MB  CPU {s.cpu_percent if s.cpu_percent is not None else '-':>5}%  "
            f"fd {s.open_fds if s.open_fds is not None else '-':>3}  thr {s.threads if s.threads is not None else '-':>3}  "
            f"frames {s.frames_in:>11,}  drops(k/a/q) {s.kernel_drops}/{s.agent_drops}/{s.frames_dropped}  flows {s.flows_active:>6,}  {s.health}")


def main(argv: list[str] | None = None, *, env: dict[str, str] | None = None) -> int:
    env = dict(os.environ) if env is None else env
    try:
        args = build_parser().parse_args(argv)
        duration, interval, warmup = parse_duration(args.duration), parse_duration(args.interval), parse_duration(args.warmup, allow_zero=True)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    except ValueError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 2
    criteria = SoakCriteria(warmup_s=warmup, max_rss_slope_mb_per_h=args.max_rss_slope, max_rss_growth_mb=args.max_rss_growth,
                            max_drop_ratio=args.max_drop_ratio)

    if args.analyze is not None:
        try:
            samples = read_csv(args.analyze)
        except (OSError, KeyError, ValueError) as exc:
            print(f"エラー: CSV を読めません: {args.analyze}: {exc}", file=sys.stderr)
            return 2
        report = analyze(samples, criteria=criteria)
        print(report.text())
        return 0 if report.ok else 1

    token = env.get("NETSENTINEL_API_TOKEN", "")
    if args.token_file is not None:
        try:
            token = args.token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            print(f"エラー: トークンを読めません: {args.token_file}: {exc.strerror or exc}", file=sys.stderr)
            return 2
    if not token:
        print("エラー: トークンがありません(--token-file か環境変数 NETSENTINEL_API_TOKEN)", file=sys.stderr)
        return 2

    fetch = http_fetcher(args.url, token)
    try:
        fetch()  # 最初に 1 回だけ試す: 最初から繋がらないなら、長く待たずに知らせる
    except OSError as exc:
        print(f"エラー: API に接続できません({args.url}): {exc}", file=sys.stderr)
        return 3
    print(f"観測を始めます: {duration / 3600:.2f} 時間、{interval:.0f} 秒ごと。Ctrl-C で止めても、そこまでを判定します", file=sys.stderr)
    result = run_soak(fetch, interval_s=interval, duration_s=duration, csv_path=args.csv,
                      on_sample=None if args.quiet else lambda s: print(_line(s), file=sys.stderr, flush=True))
    report = analyze(result.samples, result.unreachable, criteria=criteria,
                     max_consecutive_unreachable=result.max_consecutive_unreachable, ended_unreachable=result.ended_unreachable)
    print(report.text())
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
