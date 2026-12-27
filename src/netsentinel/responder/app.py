"""responder の組み立て(Composition Root)とコマンドライン。

    sudo python -m netsentinel.responder                       # 開発時(sudo で起動した人だけが接続できる)
    python -m netsentinel.responder --allow-user netsentinel   # 本番(core のユーザー名で許可する)

本番は systemd(deploy/netsentinel-responder.service。CAP_NET_ADMIN だけ)。docs/response.md を参照。
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from collections.abc import Mapping
from pathlib import Path

from netsentinel.core.errors import IpcError
from netsentinel.core.users import resolve_user_uids
from netsentinel.response.safety import parse_networks
from netsentinel.responder.backend import BackendError, FakeBackend, FirewallBackend, NftBackend
from netsentinel.responder.server import Handler, ResponderConfig, ResponderServer

DEFAULT_SOCKET = Path("/run/netsentinel-responder/responder.sock")
log = logging.getLogger("netsentinel.responder")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netsentinel.responder", description="NetSentinel responder(nftables を操作する特権プロセス)")
    p.add_argument("--socket", type=Path, default=DEFAULT_SOCKET, help=f"待ち受けるソケット(既定 {DEFAULT_SOCKET})")
    p.add_argument("--allow-uid", dest="allow_uid", action="append", type=int, default=[], metavar="UID",
                   help="接続を許可する uid(複数指定可。--allow-user と合わせて指定がなければ、sudo の実行者、なければ自分自身)")
    p.add_argument("--allow-user", dest="allow_user", action="append", default=[], metavar="NAME",
                   help="接続を許可するユーザー名(複数指定可。起動時に uid を調べる。無いユーザーは起動エラー)")
    p.add_argument("--socket-uid", type=int, default=None, help="ソケットの所有者 uid(既定: sudo の実行者)")
    p.add_argument("--socket-gid", type=int, default=None, help="ソケットの所有者 gid(既定: sudo の実行者)")
    p.add_argument("--protect", action="append", default=[], metavar="ADDR|CIDR",
                   help="絶対に遮断しないアドレス / ネットワーク(複数指定可)。自分・ゲートウェイ・DNS は、指定しなくても自動で保護する")
    p.add_argument("--max-ttl", type=int, default=86400, help="遮断の期限(秒)の上限。これを超える要求は拒否する(既定 86400)")
    p.add_argument("--max-entries", type=int, default=256, help="同時に遮断できる数の上限(既定 256)")
    p.add_argument("--max-new-per-min", type=int, default=10, help="1 分あたりに追加できる数の上限(既定 10)")
    p.add_argument("--nft", default="/usr/sbin/nft", help="nft の絶対パス(既定 /usr/sbin/nft)")
    p.add_argument("--remove-table-on-exit", action="store_true",
                   help="終了時にテーブルごと消す(既定: 残す。期限はカーネルが数えるので、responder が止まっても期限で解除される)")
    p.add_argument("--fake-backend", action="store_true", help="(試験用)nftables に触らず、メモリ上で動く")
    p.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def _env_int(env: Mapping[str, str], name: str) -> int | None:
    value = env.get(name, "")
    return int(value) if value.isascii() and value.isdecimal() else None


def build_config(args: argparse.Namespace, env: Mapping[str, str], euid: int) -> ResponderConfig:
    sudo_uid, sudo_gid = _env_int(env, "SUDO_UID"), _env_int(env, "SUDO_GID")
    via_sudo = euid == 0 and sudo_uid is not None
    allowed = frozenset(args.allow_uid) | resolve_user_uids(args.allow_user)
    if not allowed:  # 何も指定しなければ、開発用の既定(指定したときは、指定した相手だけ)
        allowed = frozenset({sudo_uid if via_sudo else euid})  # type: ignore[arg-type]
    try:
        protect = parse_networks(args.protect)
    except ValueError as exc:
        raise ValueError(f"--protect が IP アドレス / CIDR として読めません: {exc}") from exc
    if not args.nft.startswith("/") and not args.fake_backend:
        raise ValueError("--nft は絶対パスで指定してください")
    return ResponderConfig(
        socket_path=args.socket, allowed_uids=allowed, protect=protect, max_ttl_s=args.max_ttl, max_entries=args.max_entries,
        max_new_per_min=args.max_new_per_min,
        socket_uid=args.socket_uid if args.socket_uid is not None else (sudo_uid if via_sudo else None),
        socket_gid=args.socket_gid if args.socket_gid is not None else (sudo_gid if via_sudo else None))


def make_backend(args: argparse.Namespace) -> FirewallBackend:
    if args.fake_backend:
        return FakeBackend()
    return NftBackend(nft_path=args.nft, remove_table_on_close=args.remove_table_on_exit)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=args.log_level, stream=sys.stderr, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        config = build_config(args, os.environ, os.geteuid())
    except ValueError as exc:
        print(f"設定エラー: {exc}", file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        log.warning("root で動作しています(開発用)。本番では systemd の AmbientCapabilities で CAP_NET_ADMIN だけを付与してください: docs/response.md")
    backend = make_backend(args)
    try:
        backend.ensure_ready()
    except BackendError as exc:
        print(f"起動エラー: nftables を使えません: {exc}", file=sys.stderr)
        return 1
    server = ResponderServer(config, Handler(config, backend))
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _s, _f: server.shutdown())
    try:
        server.serve_forever()
    except IpcError as exc:
        print(f"起動エラー: {exc}", file=sys.stderr)
        return 1
    finally:
        backend.close()
    return 0
