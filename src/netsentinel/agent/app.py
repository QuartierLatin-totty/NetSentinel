"""capture-agent の組み立て(Composition Root)とコマンドライン。

    sudo .venv/bin/python -m netsentinel.agent --allow eth0 --allow lo

開発中は sudo で起動する。sudo 経由なら、接続を許可する uid とソケットの所有者は、
SUDO_UID / SUDO_GID(= sudo を実行した開発者)に自動で設定される。
本番の権限付与(setcap / systemd)は docs/agent-privileges.md を参照。
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from collections.abc import Mapping
from pathlib import Path

from netsentinel.capture.engines import AfPacketEngine, AutoEngine, RingEngine
from netsentinel.capture.interfaces_list import list_interfaces
from netsentinel.core.errors import IpcError
from netsentinel.core.interfaces import CaptureEngine
from netsentinel.core.users import resolve_user_uids
from netsentinel.ipc.server import AgentConfig, AgentServer

DEFAULT_RUN_DIR = Path("/run/netsentinel")
DEFAULT_RING_MB = 16

log = logging.getLogger("netsentinel.agent")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netsentinel.agent", description="NetSentinel capture agent(特権プロセス)")
    p.add_argument("--run-dir", type=Path, default=DEFAULT_RUN_DIR,
                   help=f"ソケットを置くディレクトリ(既定 {DEFAULT_RUN_DIR})")
    p.add_argument("--allow", dest="allow", action="append", default=[], metavar="IFACE",
                   help="キャプチャを許可するインターフェース(必須。複数指定可)")
    p.add_argument("--allow-uid", dest="allow_uid", action="append", type=int, default=[], metavar="UID",
                   help="接続を許可する uid(複数指定可。--allow-user と合わせて指定がなければ、sudo の実行者、なければ自分自身)")
    p.add_argument("--allow-user", dest="allow_user", action="append", default=[], metavar="NAME",
                   help="接続を許可するユーザー名(複数指定可。起動時に uid を調べる。無いユーザーは起動エラー)")
    p.add_argument("--socket-uid", type=int, default=None, help="ソケットの所有者 uid(既定: sudo の実行者)")
    p.add_argument("--socket-gid", type=int, default=None, help="ソケットの所有者 gid(既定: sudo の実行者)")
    p.add_argument("--default-snaplen", type=int, default=256)
    p.add_argument("--max-snaplen", type=int, default=2048, help="core が要求できる snaplen の上限")
    p.add_argument("--queue-frames", type=int, default=8192, help="capture→sender 間のキューの大きさ(フレーム数)")
    p.add_argument("--ring-mb", type=int, default=DEFAULT_RING_MB,
                   help="mmap 受信リングの大きさ(MiB)。0 で無効(従来のソケット受信のみ)。"
                        f"既定 {DEFAULT_RING_MB}。net.core.rmem_max に縛られず、取りこぼしが減る")
    p.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def _env_int(env: Mapping[str, str], name: str) -> int | None:
    value = env.get(name, "")
    return int(value) if value.isascii() and value.isdecimal() else None


def build_config(args: argparse.Namespace, env: Mapping[str, str], euid: int) -> AgentConfig:
    """コマンドライン引数と環境から AgentConfig を作る。不正なら ValueError。"""
    if not args.allow:
        raise ValueError("--allow でキャプチャを許可するインターフェースを1つ以上指定してください"
                         "(例: --allow eth0 --allow lo)")
    sudo_uid, sudo_gid = _env_int(env, "SUDO_UID"), _env_int(env, "SUDO_GID")
    invoked_via_sudo = euid == 0 and sudo_uid is not None  # root かつ sudo 経由のときだけ SUDO_* を信用する

    allowed_uids = frozenset(args.allow_uid) | resolve_user_uids(args.allow_user)
    if not allowed_uids:  # 何も指定しなければ、開発用の既定(指定したときは、指定した相手だけ)
        allowed_uids = frozenset({sudo_uid if invoked_via_sudo else euid})  # type: ignore[arg-type]
    socket_uid = args.socket_uid if args.socket_uid is not None else (sudo_uid if invoked_via_sudo else None)
    socket_gid = args.socket_gid if args.socket_gid is not None else (sudo_gid if invoked_via_sudo else None)
    return AgentConfig(
        run_dir=args.run_dir,
        allowed_interfaces=frozenset(args.allow),
        allowed_uids=allowed_uids,
        default_snaplen=args.default_snaplen,
        max_snaplen=args.max_snaplen,
        queue_frames=args.queue_frames,
        ring_mb=args.ring_mb,
        socket_uid=socket_uid,
        socket_gid=socket_gid,
    )


def make_engine(iface: str, snaplen: int, bpf_filter: str | None, ring_mb: int = DEFAULT_RING_MB) -> CaptureEngine:
    """core の要求からキャプチャエンジンを作る。フィルタ式はここ(agent)でコンパイルされる。

    ring_mb > 0 なら mmap リングを優先し、確保できなければ AF_PACKET ソケットに切り替える。
    """
    socket_engine = AfPacketEngine(iface, snaplen=snaplen, bpf_filter=bpf_filter)
    if ring_mb <= 0:
        return socket_engine
    ring = RingEngine(iface, snaplen=snaplen, bpf_filter=bpf_filter, ring_bytes=ring_mb * 1024 * 1024)
    return AutoEngine(ring, socket_engine)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=args.log_level, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        config = build_config(args, os.environ, os.geteuid())
    except ValueError as exc:
        print(f"設定エラー: {exc}", file=sys.stderr)
        return 2

    if os.geteuid() == 0:
        log.warning("root で動作しています(開発用)。本番では setcap か systemd の AmbientCapabilities で "
                    "CAP_NET_RAW だけを付与してください: docs/agent-privileges.md")

    server = AgentServer(config, engine_factory=lambda i, s, f: make_engine(i, s, f, ring_mb=config.ring_mb), interface_lister=list_interfaces)
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _s, _f: server.shutdown())
    try:
        server.serve_forever()
    except IpcError as exc:
        print(f"起動エラー: {exc}", file=sys.stderr)
        return 1
    return 0
