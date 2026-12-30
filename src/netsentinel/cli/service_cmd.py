"""サービス運用のコマンド: `netsentinel run` / `netsentinel config ...` / `netsentinel db ...`。

終了コード: 0 正常 / 1 実行中の失敗(再起動すれば直るかもしれない) / 2 使い方の誤り /
           78 設定の誤り(待っても直らない。systemd の RestartPreventExitStatus=78 で、再起動の無限ループにしない)
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import shutil
import sys
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

from netsentinel.analysis.describe import proto_name
from netsentinel.cli.live_render import safe_text
from netsentinel.config import (
    AppConfig,
    config_to_dict,
    example_toml,
    find_config_path,
    load_config,
    read_api_token,
    read_secret_dsn,
    setup_logging,
)
from netsentinel.config.profiles import PROFILES, profile_toml
from netsentinel.core.errors import AgentError, ConfigError, IpcError, NetSentinelError, StorageError
from netsentinel.core.interfaces import Repository
from netsentinel.core.models import FlowQuery, FlowRecord
from netsentinel.core.timespec import parse_when
from netsentinel.service.runner import Service, build_repository
from netsentinel.storage.capacity import CapacityPolicy, enforce_capacity
from netsentinel.storage.retention import PurgeResult, RetentionPolicy, purge

EX_CONFIG = 78
_NS = 1_000_000_000
log = logging.getLogger("netsentinel.cli")


# ---------------------------------------------------------------- 共通
def _add_config_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument("-c", "--config", type=Path, default=None, help="設定ファイル(TOML)。省略すると $NETSENTINEL_CONFIG、/etc/netsentinel/netsentinel.toml の順")


def _load(args: argparse.Namespace, env: dict[str, str] | os._Environ[str]) -> AppConfig:
    return load_config(args.config, env)


def _fail(message: str, code: int) -> int:
    print(message, file=sys.stderr)
    return code


def fmt_time(ns: int) -> str:
    try:
        return datetime.fromtimestamp(ns / _NS, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    except (OverflowError, OSError, ValueError):
        return f"?{ns}"


def fmt_bytes(n: int) -> str:
    v = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if v < 1024 or unit == "TiB":
            return f"{int(v)} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024
    return str(n)


def format_flow(f: FlowRecord) -> str:
    end = f.end_reason.name if f.end_reason is not None else "-"
    return (f"{fmt_time(f.end_ns)} {proto_name(f.proto):<6} {f.client_ip}:{f.client_port} -> {f.server_ip}:{f.server_port}  "
            f"{f.packets} pkts {fmt_bytes(f.bytes)}  {f.duration_s:.2f}s  {f.tcp_state.name}/{end}")


# ---------------------------------------------------------------- run
def build_run_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netsentinel run", description="常駐サービスとして監視する(取り込み・解析・DB への保存)")
    _add_config_arg(p)
    p.add_argument("-i", "--iface", default=None, help="監視するインターフェース(設定の [agent] iface を上書き)")
    p.add_argument("--pcap", type=Path, default=None, help="agent の代わりに pcap / pcapng を取り込む(特権不要。DB への取り込みの確認に)")
    p.add_argument("--speed", type=float, default=None, help="--pcap の再生速度(省略 = 一気に)")
    p.add_argument("--duration", type=float, default=None, help="この秒数で終了(試験用)")
    p.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"], default=None)
    return p


def run_main(argv: Sequence[str] | None = None, *, env: dict[str, str] | None = None) -> int:
    args = build_run_parser().parse_args(argv)
    env = dict(os.environ) if env is None else env
    try:
        cfg = _load(args, env)
        if args.iface:
            cfg = dataclasses.replace(cfg, agent=dataclasses.replace(cfg.agent, iface=args.iface))
        if args.log_level:
            cfg = dataclasses.replace(cfg, logging=dataclasses.replace(cfg.logging, level=args.log_level))
        setup_logging(cfg.logging)
        service = Service(cfg, env=env, pcap=args.pcap, speed=args.speed, duration=args.duration)
        return service.run()
    except ConfigError as exc:
        return _fail(f"設定エラー: {exc}", EX_CONFIG)
    except AgentError as exc:
        return _fail(f"agent に拒否されました: {exc.message}(code={exc.code})。agent の許可設定と、この設定の [agent] を確認してください", EX_CONFIG)
    except StorageError as exc:
        return _fail(f"保存先のエラー: {exc}", EX_CONFIG if not exc.retryable else 1)
    except IpcError as exc:
        return _fail(f"agent との通信に失敗しました: {exc}", 1)
    except ValueError as exc:
        return _fail(f"エラー: {exc}", 2)
    except NetSentinelError as exc:
        return _fail(f"エラー: {exc}", 1)
    except OSError as exc:
        return _fail(f"エラー: {exc}", 1)


# ---------------------------------------------------------------- config
def config_main(argv: Sequence[str] | None = None, *, env: dict[str, str] | None = None, out=None) -> int:
    out = out if out is not None else sys.stdout
    p = argparse.ArgumentParser(prog="netsentinel config", description="設定の検査・表示")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, help_ in (("check", "設定ファイルを検査する(構文・未知のキー・型・範囲・権限)"), ("show", "有効な設定(既定値を含む)を JSON で表示する")):
        sp = sub.add_parser(name, help=help_)
        _add_config_arg(sp)
    ex = sub.add_parser("example", help="注釈つきの設定ファイルの例を出力する")
    ex.add_argument("--profile", choices=PROFILES, default="default", help="small = 小型機向け(覚えておく量だけを小さくした設定。変えたい行だけの短い TOML)")
    args = p.parse_args(argv)
    env = dict(os.environ) if env is None else env
    if args.cmd == "example":
        out.write(example_toml() if args.profile == "default" else profile_toml(args.profile))
        return 0
    try:
        cfg = _load(args, env)
        path = find_config_path(args.config, env)
        if args.cmd == "show":
            print(json.dumps(config_to_dict(cfg), indent=2, ensure_ascii=False, sort_keys=True), file=out)
            return 0
        try:
            cfg.agent.trusted_uids()
        except ValueError as exc:
            raise ConfigError(f"[agent] users: {exc}") from exc
        problems = readiness_warnings(cfg, env)
    except ConfigError as exc:
        return _fail(f"NG: {exc}", EX_CONFIG)
    print(f"OK: {path if path else '(設定ファイルなし: 既定値)'}", file=out)
    for w in problems:
        print(f"注意: {w}", file=out)
    return 0


def _disk_shortfall_mb(db: Path, max_size_mb: int) -> int:
    """上限まで増えたとき、ディスクに何 MB 足りないか(調べられなければ 0)。"""
    try:
        free = shutil.disk_usage(db.parent).free
        size = db.stat().st_size if db.exists() else 0
    except OSError:
        return 0
    return max(max_size_mb - ((free + size) >> 20), 0)


def readiness_warnings(cfg: AppConfig, env: dict[str, str] | os._Environ[str]) -> list[str]:
    """設定として正しいが、`run` で困りそうな点(エラーではない)。"""
    out = []
    if not cfg.agent.iface:
        out.append("[agent] iface が空です。run には iface(または --pcap)が必要です")
    st = cfg.storage
    if st.backend == "none":
        out.append("[storage] backend = none: 何も保存されません(画面・API の統計だけ)")
    if st.backend == "postgres":
        try:
            read_secret_dsn(st.dsn_env, st.dsn_file, env)
        except ConfigError as exc:
            out.append(str(exc))
    if st.backend == "sqlite" and not Path(st.path).parent.is_dir():
        out.append(f"[storage] path の親ディレクトリがありません: {Path(st.path).parent}")
    elif st.backend == "sqlite" and st.retention.max_size_mb and (short := _disk_shortfall_mb(Path(st.path), st.retention.max_size_mb)) > 0:
        out.append(f"[storage.retention] max_size_mb = {st.retention.max_size_mb} に対して、DB を置くディスクの空きが約 {short} MB 足りません。"
                   "上限に達する前にディスクが満杯になりえます(max_size_mb を小さくしてください)")
    if cfg.api.enabled:
        try:
            read_api_token(cfg.api.token_env, cfg.api.token_file, env)
        except ConfigError as exc:
            out.append(str(exc))
        if st.backend == "none":
            out.append("[api] 保存が無効(backend = none)なので、履歴の API(flows / traffic / events / runs)は 404 を返します。live の API だけ使えます")
    if st.backend != "none" and st.traffic_grace_s > cfg.stats.keep_minutes * 60:
        out.append("[storage] traffic_grace_s が [stats] keep_minutes より長く、通信量が保存される前に統計から消える恐れがあります")
    return out


# ---------------------------------------------------------------- api
def api_main(argv: Sequence[str] | None = None, *, out=None) -> int:
    """`netsentinel api token [--write FILE]`: API のトークンを作る。"""
    from netsentinel.api import new_token, write_token_file  # noqa: PLC0415

    out = out if out is not None else sys.stdout
    p = argparse.ArgumentParser(prog="netsentinel api", description="API の補助コマンド")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("token", help="新しいトークン(256 ビットの乱数)を作る")
    sp.add_argument("--write", metavar="FILE", default=None, help="画面に出さず、0600 の新しいファイルに書く(既にあれば失敗する)。設定の [api] token_file に指定する")
    args = p.parse_args(argv)
    token = new_token()
    if args.write:
        try:
            write_token_file(args.write, token)
        except OSError as exc:
            return _fail(f"書けません: {args.write}: {exc.strerror or exc}", 1)
        print(f"トークンを {args.write} に書きました(権限 0600)。設定の [api] token_file = {args.write!r} を指定してください", file=out)
    else:
        print(token, file=out)
    return 0


# ---------------------------------------------------------------- db
def _open(args: argparse.Namespace, env: dict[str, str] | os._Environ[str]) -> tuple[AppConfig, Repository]:
    cfg = _load(args, env)
    repo = build_repository(cfg, env)
    if repo is None:
        raise ConfigError("[storage] backend が none です。sqlite か postgres を設定してください")
    if cfg.storage.backend == "memory":
        raise ConfigError("[storage] backend = memory は、プロセスの中だけの保存です。db コマンドでは使えません")
    return cfg, repo


def db_main(argv: Sequence[str] | None = None, *, env: dict[str, str] | None = None, out=None, clock_ns: Callable[[], int] = time.time_ns) -> int:
    out = out if out is not None else sys.stdout
    p = argparse.ArgumentParser(prog="netsentinel db", description="DB の管理と、保存したデータの検索")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name: str, help_: str) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_)
        _add_config_arg(sp)
        return sp

    add("migrate", "スキーマを最新にする(何度実行しても安全)")
    add("status", "スキーマの version・件数・直近の run")
    add("runs", "run(起動 1 回ごとの記録)の一覧").add_argument("--limit", type=int, default=20)
    sp = add("purge", "保存期間を過ぎたデータを削除する(設定の [storage.retention] に従う。日数は上書きできる)")
    for k in ("flows", "traffic", "events", "alerts"):
        sp.add_argument(f"--{k}-days", type=float, default=None)
    sp.add_argument("--batch", type=int, default=None)
    add("backup", "SQLite の DB の写しを作る(サービスを動かしたままでよい。すでにあるファイルは上書きしない)").add_argument("destination")
    add("compact", "SQLite のファイルを作り直して小さくする(サービスを止めてから)")
    sp = add("flows", "フローを検索する(新しい順)")
    sp.add_argument("--since", default="1h", help="例: 30m / 2h / 7d / ISO 8601(既定 1h)")
    sp.add_argument("--until", default=None)
    sp.add_argument("--addr", default=None, help="client / server どちらかの IP アドレス")
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--proto", type=int, default=None, help="IP プロトコル番号(6 = TCP, 17 = UDP)")
    sp.add_argument("--run", type=int, default=None)
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--json", action="store_true")
    sp = add("traffic", "分ごとの通信量")
    sp.add_argument("--since", default="1h")
    sp.add_argument("--until", default=None)
    sp.add_argument("--json", action="store_true")
    sp = add("events", "健全性イベント(いつ、何が見えていなかったか)")
    sp.add_argument("--since", default="24h")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--json", action="store_true")
    sp = add("alerts", "検知のアラート(新しい順)")
    sp.add_argument("--since", default="24h")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--detector", default=None, help="port_scan / syn_flood / dns / beacon / bad_ip / fanout / conn_fail / volume / long_conn / odd_packets")
    sp.add_argument("--min-severity", type=int, default=0, choices=(0, 1, 2, 3), help="1 LOW / 2 MEDIUM / 3 HIGH")
    sp.add_argument("--addr", default=None, help="送信元・宛先どちらかの IP アドレス")
    sp.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    env = dict(os.environ) if env is None else env
    repo: Repository | None = None
    try:
        cfg, repo = _open(args, env)
        return _db_command(args, cfg, repo, out, clock_ns)
    except ConfigError as exc:
        return _fail(f"設定エラー: {exc}", EX_CONFIG)
    except StorageError as exc:
        return _fail(f"保存先のエラー: {exc}", 1)
    except ValueError as exc:
        return _fail(f"エラー: {exc}", 2)
    finally:
        if repo is not None:
            repo.close()


def _usage_line(repo: Repository, cfg: AppConfig) -> str:
    u, r = repo.usage(), cfg.storage.retention
    limit = fmt_bytes(r.max_size_mb << 20) if r.max_size_mb else "なし"
    line = f"データの大きさ: {fmt_bytes(u.used_bytes)}(ディスク上 {fmt_bytes(u.allocated_bytes)})/ 上限: {limit}"
    return line if u.free_disk_bytes is None else line + f" / ディスクの空き: {fmt_bytes(u.free_disk_bytes)}"


def _db_command(args: argparse.Namespace, cfg: AppConfig, repo: Repository, out, clock_ns: Callable[[], int]) -> int:
    now = clock_ns()
    cmd = args.cmd
    if cmd == "migrate":
        before = repo.schema_version()
        applied = repo.migrate()
        print(f"スキーマ: version {before} → {repo.schema_version()}" + (f"(適用: {applied})" if applied else "(変更なし)"), file=out)
    elif cmd == "status":
        c = repo.counts()
        print(f"スキーマ version: {c.schema_version}\nrun: {c.runs} / フロー: {c.flows} / 通信量(分): {c.traffic_minutes} / イベント: {c.events} / アラート: {c.alerts} / 「初めて」: {c.seen} / 1 時間の要約: {c.host_hours}", file=out)
        for r in repo.runs(5) if c.schema_version else []:
            end = fmt_time(r.ended_ns) if r.ended_ns is not None else "実行中(または異常終了)"
            print(f"  run {r.run_id}: {fmt_time(r.started_ns)} → {end} {r.end_reason} {safe_text(r.iface)}", file=out)
        print(_usage_line(repo, cfg), file=out)
    elif cmd == "backup":
        repo.backup(args.destination)
        print(f"写しを作りました: {args.destination}(権限 0600。ほかの人の通信の記録を含みうるので、扱いに注意してください)", file=out)
    elif cmd == "compact":
        before = repo.usage().allocated_bytes
        repo.compact()
        print(f"作り直しました: {fmt_bytes(before)} → {fmt_bytes(repo.usage().allocated_bytes)}", file=out)
    elif cmd == "runs":
        for r in repo.runs(max(1, args.limit)):
            end = fmt_time(r.ended_ns) if r.ended_ns is not None else "-"
            print(f"{r.run_id}\t{fmt_time(r.started_ns)}\t{end}\t{safe_text(r.end_reason)}\t{safe_text(r.iface)}", file=out)
    elif cmd == "purge":
        keep = cfg.storage.retention
        policy = RetentionPolicy(keep.flows_days if args.flows_days is None else args.flows_days,
                                 keep.traffic_days if args.traffic_days is None else args.traffic_days,
                                 keep.events_days if args.events_days is None else args.events_days,
                                 keep.alerts_days if args.alerts_days is None else args.alerts_days,
                                 keep.response_days, keep.history_days)
        res: PurgeResult = purge(repo, policy, now, batch=args.batch or cfg.storage.purge_batch)
        print(f"削除: フロー {res.flows} / 通信量(分) {res.traffic} / イベント {res.events} / アラート {res.alerts} / 対応 {res.response} / 履歴 {res.history} / run {res.runs}", file=out)
        capped = enforce_capacity(repo, CapacityPolicy(keep.max_size_mb << 20, keep.min_free_mb << 20), batch=args.batch or cfg.storage.purge_batch)
        if capped.deleted:
            print("容量の上限のために削除: " + " / ".join(f"{k} {v}" for k, v in capped.deleted.items()), file=out)
        print(_usage_line(repo, cfg), file=out)
        if capped.over_limit:
            print("注意: 古いデータを消しても、容量の上限に収まりません(max_size_mb を大きくしてください)", file=out)
        if capped.needs_compact:
            print("注意: ファイルは上限より大きいままです。サービスを止めて `netsentinel db compact` で小さくできます", file=out)
    elif cmd == "flows":
        q = FlowQuery(since_ns=parse_when(args.since, now) if args.since else None, until_ns=parse_when(args.until, now) if args.until else None,
                      addr=args.addr, port=args.port, proto=args.proto, run_id=args.run, limit=args.limit)
        rows = repo.query_flows(q)
        for f in rows:
            print(json.dumps(f.to_dict(), ensure_ascii=False) if args.json else format_flow(f), file=out)
    elif cmd == "traffic":
        since = parse_when(args.since, now) // _NS
        until = parse_when(args.until, now) // _NS if args.until else now // _NS + 60
        for pt in repo.query_traffic(since, until):
            c = pt.counters
            if args.json:
                print(json.dumps({"start_ns": pt.start_ns, **c._asdict(), "packets": c.packets, "bytes": c.bytes}), file=out)
            else:
                print(f"{fmt_time(pt.start_ns)}  {c.packets} pkts  {fmt_bytes(c.bytes)}  (in {fmt_bytes(c.bytes_in)} / out {fmt_bytes(c.bytes_out)})", file=out)
    elif cmd == "events":
        for e in repo.query_events(parse_when(args.since, now), args.limit):
            if args.json:
                print(json.dumps({"ts_ns": e.ts_ns, "level": e.level, "code": e.code, "message": e.message, "run_id": e.run_id}, ensure_ascii=False), file=out)
            else:
                lv = {0: "OK  ", 1: "WARN", 2: "CRIT"}.get(e.level, str(e.level))
                print(f"{fmt_time(e.ts_ns)} {lv} {safe_text(e.code, 40)} {safe_text(e.message, 200)}", file=out)
    elif cmd == "alerts":
        for a in repo.query_alerts(parse_when(args.since, now), args.limit, detector=args.detector, min_severity=args.min_severity, addr=args.addr):
            if args.json:
                print(json.dumps(a.to_dict(), ensure_ascii=False), file=out)
            else:
                print(f"{fmt_time(a.ts_ns)} {a.severity.name:<6} {safe_text(a.detector, 12)}/{safe_text(a.kind, 16)} {safe_text(a.message, 300)}", file=out)
    return 0


__all__ = ["EX_CONFIG", "api_main", "config_main", "db_main", "format_flow", "parse_when", "run_main"]
