"""`netsentinel detect`: 検知の確認と調整の道具(保存も API も使わない)。

    netsentinel detect pcap capture.pcap [-c netsentinel.toml] [--json]   pcap を流して、出るアラートを見る(しきい値の調整に)
    netsentinel detect check-list blocklist.txt [...]                      悪性 IP の一覧が読めるか確かめる

`detect pcap` は、設定ファイルの [detect] を使い、実際の通信を録ったもの(`netsentinel pcap record`)で、
「何が、どのしきい値で、アラートになるか」を、本番に入れる前に確かめる。誤検知が出る通信を見つけたら、しきい値・許可リストを調整する。
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from netsentinel.cli.live_render import safe_text
from netsentinel.cli.service_cmd import EX_CONFIG, fmt_time
from netsentinel.config import load_config
from netsentinel.core.errors import ConfigError, NetSentinelError
from netsentinel.core.models import Alert
from netsentinel.detect.iplist import load_ip_list
from netsentinel.detect.netset import IpSet
from netsentinel.pcap import PcapFileSource
from netsentinel.pipeline import Pipeline
from netsentinel.service.monitor import Monitor


def replay(path: Path, cfg_path: Path | None, env: dict[str, str]) -> tuple[list[Alert], Monitor]:
    """pcap を最後まで流して、出たアラート(時刻順)と、流し終えた Monitor を返す。"""
    cfg = load_config(cfg_path, env)
    alerts: list[Alert] = []
    monitor = Monitor(path.name, wall_clock=False, stats_config=cfg.stats, flow_config=cfg.flow, health_config=cfg.health,
                      detect_config=cfg.detect, on_alert=[alerts.append])
    if monitor.detect is None:
        raise ConfigError("[detect] enabled = false です。検知を有効にしてください")
    pipeline = Pipeline(PcapFileSource(path, speed=None), [monitor.make_sink()], overflow="block")
    monitor.pipeline = pipeline
    pipeline.run()
    monitor.finish()
    alerts.sort(key=lambda a: a.ts_ns)
    return alerts, monitor


def main(argv: Sequence[str] | None = None, *, env: dict[str, str] | None = None, out=None) -> int:
    import os  # noqa: PLC0415

    out = out if out is not None else sys.stdout
    env = dict(os.environ) if env is None else env
    p = argparse.ArgumentParser(prog="netsentinel detect", description="検知の確認と調整")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("pcap", help="pcap を流して、出るアラートを見る")
    sp.add_argument("file", type=Path)
    sp.add_argument("-c", "--config", type=Path, default=None)
    sp.add_argument("--json", action="store_true", help="1 行 1 アラートの JSON")
    sp = sub.add_parser("check-list", help="悪性 IP の一覧が読めるか確かめる")
    sp.add_argument("files", nargs="+", type=Path)
    args = p.parse_args(argv)
    try:
        if args.cmd == "pcap":
            if not args.file.is_file():
                print(f"エラー: pcap が見つかりません: {args.file}", file=sys.stderr)
                return 2
            alerts, monitor = replay(args.file, args.config, env)
            for a in alerts:
                if args.json:
                    print(json.dumps(a.to_dict(), ensure_ascii=False), file=out)
                else:
                    print(f"{fmt_time(a.ts_ns)} {a.severity.name:<6} {safe_text(a.detector, 12)}/{safe_text(a.kind, 16)} {safe_text(a.message, 300)}", file=out)
            st = monitor.detect.stats()  # type: ignore[union-attr]
            if not args.json:
                print(f"--\nアラート {st.alerts} 件(同じ内容をまとめた数 {st.suppressed_cooldown}、許可リストで除いた数 {st.suppressed_allowlist}、"
                      f"検知器の例外 {st.errors}、停止した検知器 {', '.join(st.disabled) or 'なし'})", file=out)
            return 0
        for path in args.files:
            ipset = IpSet()
            st = load_ip_list(str(path), ipset)
            print(f"{path}: {st.entries} 件(読めなかった行 {st.skipped}" + (f"、例: {' / '.join(safe_text(e, 60) for e in st.examples)}" if st.skipped else "") + ")", file=out)
        return 0
    except ConfigError as exc:
        print(f"設定エラー: {exc}", file=sys.stderr)
        return EX_CONFIG
    except NetSentinelError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1
