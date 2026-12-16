"""`netsentinel detect`: 検知の確認と調整の道具(保存も API も使わない)。

    netsentinel detect pcap capture.pcap [-c netsentinel.toml] [--json]   pcap を流して、出るアラートを見る(しきい値の調整に)
    netsentinel detect eval cases.json [-c netsentinel.toml] [--snaplen N]  期待するアラートと突き合わせて、検知器ごとの検出・見逃し・誤検知を出す
    netsentinel detect check-list blocklist.txt [...]                      悪性 IP の一覧が読めるか確かめる

`detect pcap` は、設定ファイルの [detect] を使い、実際の通信を録ったもの(`netsentinel pcap record`)で、
「何が、どのしきい値で、アラートになるか」を、本番に入れる前に確かめる。誤検知が出る通信を見つけたら、しきい値・許可リストを調整する。
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from netsentinel.cli.live_render import safe_text
from netsentinel.cli.service_cmd import EX_CONFIG, fmt_time
from netsentinel.config import load_config
from netsentinel.core.errors import ConfigError, NetSentinelError
from netsentinel.core.models import Alert, FrameBatch, FrameSourceStats
from netsentinel.detect.iplist import load_ip_list
from netsentinel.detect.netset import IpSet
from netsentinel.pcap import PcapFileSource
from netsentinel.pipeline import Pipeline
from netsentinel.service.monitor import Monitor


class TruncatingSource:
    """別の FrameSource のフレームを、キャプチャの snaplen と同じように先頭 N バイトに切り詰める(wire_len は元のまま)。
    「この snaplen で取っていたら、検知はどうなるか」を、フルサイズで録った pcap で再現するため。"""

    def __init__(self, inner, snaplen: int) -> None:
        if snaplen < 14:
            raise ConfigError("--snaplen は 14 以上にしてください")
        self._inner, self._snaplen = inner, snaplen

    def recv_batch(self, timeout: float | None = None) -> FrameBatch | None:
        batch = self._inner.recv_batch(timeout)
        if batch is None:
            return None
        n = self._snaplen
        frames = tuple(f if len(f.data) <= n else dataclasses.replace(f, data=f.data[:n], cap_len=min(f.cap_len, n)) for f in batch.frames)
        return dataclasses.replace(batch, frames=frames)

    def stats(self) -> FrameSourceStats:
        return self._inner.stats()

    def close(self) -> None:
        self._inner.close()


def replay(path: Path, cfg_path: Path | None, env: dict[str, str], snaplen: int | None = None) -> tuple[list[Alert], Monitor]:
    """pcap を最後まで流して、出たアラート(時刻順)と、流し終えた Monitor を返す。snaplen を指定すると、その長さで切り詰めて流す。"""
    cfg = load_config(cfg_path, env)
    alerts: list[Alert] = []
    monitor = Monitor(path.name, wall_clock=False, stats_config=cfg.stats, flow_config=cfg.flow, health_config=cfg.health,
                      detect_config=cfg.detect, on_alert=[alerts.append])
    if monitor.detect is None:
        raise ConfigError("[detect] enabled = false です。検知を有効にしてください")
    source = PcapFileSource(path, speed=None)
    pipeline = Pipeline(TruncatingSource(source, snaplen) if snaplen else source, [monitor.make_sink()], overflow="block")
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
    sp.add_argument("--snaplen", type=int, default=None, help="この長さで切り詰めて流す(その snaplen で取ったら検知がどうなるかの再現)")
    sp = sub.add_parser("eval", help="期待するアラートと突き合わせて、検知器ごとの検出・見逃し・誤検知を出す")
    sp.add_argument("cases", type=Path, help="評価の一覧(JSON。形は docs/detect.md)")
    sp.add_argument("-c", "--config", type=Path, default=None)
    sp.add_argument("--snaplen", type=int, default=None, help="この長さで切り詰めて流す")
    sp.add_argument("--json", action="store_true", help="結果を JSON で出す")
    sp.add_argument("--strict", action="store_true", help="見逃しか誤検知が 1 件でもあれば、終了コード 1")
    sp = sub.add_parser("check-list", help="悪性 IP の一覧が読めるか確かめる")
    sp.add_argument("files", nargs="+", type=Path)
    args = p.parse_args(argv)
    try:
        if args.cmd == "pcap":
            if not args.file.is_file():
                print(f"エラー: pcap が見つかりません: {args.file}", file=sys.stderr)
                return 2
            alerts, monitor = replay(args.file, args.config, env, args.snaplen)
            for a in alerts:
                if args.json:
                    print(json.dumps(a.to_dict(), ensure_ascii=False), file=out)
                else:
                    print(f"{fmt_time(a.ts_ns)} {a.severity.name:<6} {safe_text(a.detector, 12)}/{safe_text(a.kind, 16)} {safe_text(a.message, 300)}", file=out)
            st = monitor.detect.stats()  # type: ignore[union-attr]
            if not args.json:
                print(f"--\nアラート {st.alerts} 件(同じ内容をまとめた数 {st.suppressed_cooldown}、許可リストで除いた数 {st.suppressed_allowlist}、"
                      f"検知器の例外 {st.errors}、停止した検知器 {', '.join(st.disabled) or 'なし'})", file=out)
                if st.blind:
                    print(f"警告: キャプチャが短くて読めなかった入力があります({', '.join(f'{k} {v} 件' for k, v in sorted(st.blind.items()))})。"
                          f"その分の検知が漏れています。snaplen を長くして録り直してください", file=out)
            return 0
        if args.cmd == "eval":
            from netsentinel.cli.detect_eval import run_eval  # noqa: PLC0415

            return run_eval(args.cases, args.config, env, snaplen=args.snaplen, as_json=args.json, strict=args.strict, out=out)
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
