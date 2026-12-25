"""netsentinel live: 流れているトラフィックを、端末にリアルタイムで表示する(Step 8)。

    # agent 経由(core 側は一般ユーザーのまま。agent は別ターミナルで sudo 起動しておく)
    python -m netsentinel.cli.live -i eth0 -f "not port 22"

    # pcap の再生(特権不要。--speed 1 で記録と同じ速さ、省略すると一気に)
    python -m netsentinel.cli.live --pcap capture.pcapng --speed 1

    # 端末でないとき(ログ・他ツールへ): 1 回の更新 = 1 行
    python -m netsentinel.cli.live -i eth0 --plain --interval 5
    python -m netsentinel.cli.live -i eth0 --json | jq .health

構成:
    Pipeline(別スレッド) ─▶ AnalysisSink ─▶ [FlowTable][TrafficStats][DnsStats]   ← LockedConsumer で排他
    メインスレッド: interval ごとに lock を取って snapshot → 描画。Ctrl-C で止めて、最後に合計を表示する。
FlowTable などはスレッド安全ではないので、「パイプラインのスレッドが on_packets を呼ぶ間」と
「表示側が読む間」を同じ lock で分ける(読むのは 1 秒に 1 回、短時間)。
"""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from netsentinel.bpf import FrameFilter
from netsentinel.cli.live_render import LiveView, render_json, render_plain, render_screen
from netsentinel.config.schema import MONITOR_SNAPLEN
from netsentinel.core.errors import AgentError, FilterError, IpcError, NetSentinelError, PcapError
from netsentinel.core.models import Direction, RawFrame
from netsentinel.ipc.client import IpcFrameSource
from netsentinel.pcap import PcapFileSource
from netsentinel.pipeline import Pipeline
from netsentinel.service.monitor import LockedConsumer, Monitor  # noqa: F401  (LockedConsumer は以前の import 先との互換)

DEFAULT_RUN_DIR = "/run/netsentinel"
log = logging.getLogger(__name__)


LiveMonitor = Monitor  # 以前の名前(Step 8)。中身は service.monitor.Monitor


# ---------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netsentinel live", description="トラフィックをリアルタイムで表示する")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("-i", "--iface", help="agent が許可しているインターフェース名")
    src.add_argument("--pcap", type=Path, help="pcap / pcapng ファイルを再生する(特権不要)")
    p.add_argument("-c", "--config", type=Path, default=None, help="設定ファイル(TOML)。[flow] [stats] [health] の値を使う(省略すると既定値)")
    p.add_argument("-f", "--filter", dest="expression", default=None, help="BPF 式")
    p.add_argument("--snaplen", type=int, default=MONITOR_SNAPLEN, help=f"1 フレームあたりの取得バイト数(既定 {MONITOR_SNAPLEN}。agent の --max-snaplen 以下)")
    p.add_argument("--run-dir", type=Path, default=Path(os.environ.get("NETSENTINEL_RUN_DIR", DEFAULT_RUN_DIR)))
    p.add_argument("--agent-uid", type=int, action="append", dest="agent_uids", help="agent を動かしているユーザーの uid(複数可)")
    p.add_argument("--speed", type=float, default=None, help="--pcap の再生速度(1 = 記録と同じ速さ。省略 = 一気に)")
    p.add_argument("--interval", type=float, default=1.0, help="表示の更新間隔(秒)")
    p.add_argument("--top", type=int, default=5, help="上位として表示する件数")
    p.add_argument("--duration", type=float, default=None, help="この秒数で終了")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--plain", action="store_true", help="1 回の更新 = 1 行のテキスト")
    mode.add_argument("--json", action="store_true", help="1 回の更新 = 1 行の JSON")
    p.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    p.add_argument("--loopback-iface", action="append", default=[], metavar="NAME",
                   help="この名前のインターフェースの IN 方向を数えない(lo は同じパケットが IN と OUT で 2 回見える)。-i lo なら自動")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    try:
        return run(args)
    except (PcapError, FilterError, ValueError) as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 0
    except OSError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1
    except AgentError as exc:
        print(f"agent に拒否されました: {exc.message}(code={exc.code})", file=sys.stderr)
        return 1
    except IpcError as exc:
        print(f"agent との通信に失敗しました: {exc}", file=sys.stderr)
        return 1
    except NetSentinelError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1


def _loopback_ifindexes(args: argparse.Namespace) -> frozenset[int]:
    names = set(args.loopback_iface)
    if args.iface == "lo":
        names.add("lo")
    out = set()
    for name in names:
        try:
            out.add(socket.if_nametoindex(name))
        except OSError as exc:
            raise ValueError(f"--loopback-iface: インターフェース {name!r} が見つかりません") from exc
    return frozenset(out)


def run(args: argparse.Namespace, *, out=None) -> int:
    out = out if out is not None else sys.stdout
    if args.interval <= 0:
        raise ValueError("--interval は正の数にしてください")
    if args.top < 1:
        raise ValueError("--top は 1 以上にしてください")
    if args.duration is not None and args.duration <= 0:
        raise ValueError("--duration は正の数にしてください")
    if args.speed is not None and args.speed <= 0:
        raise ValueError("--speed は正の数にしてください")
    if args.pcap is None and args.speed is not None:
        raise ValueError("--speed は --pcap と一緒に使います")

    replay = args.pcap is not None
    is_tty = hasattr(out, "isatty") and out.isatty()
    mode = "json" if args.json else "plain" if args.plain or not is_tty else "screen"
    color = args.color == "always" or (args.color == "auto" and mode == "screen" and is_tty and "NO_COLOR" not in os.environ)

    loopback = _loopback_ifindexes(args)
    extra: dict[str, Any] = {}
    if args.config is not None:
        import dataclasses  # noqa: PLC0415

        from netsentinel.config import load_config  # noqa: PLC0415

        cfg = load_config(args.config)
        extra = dict(stats_config=dataclasses.replace(cfg.stats, loopback_ifindexes=loopback),
                     flow_config=dataclasses.replace(cfg.flow, loopback_ifindexes=loopback), health_config=cfg.health)
    monitor = LiveMonitor(str(args.pcap.name if replay else args.iface), loopback_ifindexes=loopback,
                          wall_clock=not replay, top=args.top, **extra)
    sink = monitor.make_sink()

    if replay:
        loop_names = set(args.loopback_iface)
        bpf = FrameFilter(args.expression) if args.expression else None

        def keep(frame: RawFrame) -> bool:
            if frame.direction == Direction.IN and frame.iface in loop_names:
                return False
            return bpf is None or bpf(frame)

        source: Any = PcapFileSource(args.pcap, speed=args.speed, frame_filter=keep)
        stopper: Callable[[], Any] | None = None
    else:
        agent_uids = frozenset(args.agent_uids) if args.agent_uids else None
        source = IpcFrameSource(args.run_dir, agent_uids=agent_uids)
        stopper = None

    error: list[BaseException] = []
    done = threading.Event()
    prev_handlers: dict[int, Any] = {}
    thread: threading.Thread | None = None
    try:
        if not replay:
            source.connect()
            source.start(args.iface, snaplen=args.snaplen, bpf_filter=args.expression)
            stopper = source.stop
        pipeline = Pipeline(source, [sink], overflow="drop", stopper=stopper)
        monitor.pipeline = pipeline

        def worker() -> None:
            try:
                pipeline.run()
            except BaseException as exc:  # noqa: BLE001 - メインスレッドで報告する
                error.append(exc)
            finally:
                done.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                prev_handlers[sig] = signal.signal(sig, lambda _s, _f: pipeline.stop())
            except ValueError:  # メインスレッド以外(テスト)では設定できない
                break
        thread = threading.Thread(target=worker, name="netsentinel-live-pipeline", daemon=True)
        thread.start()
        deadline = time.monotonic() + args.duration if args.duration else None
        alt = mode == "screen"
        if alt:
            out.write("\x1b[?1049h\x1b[?25l")
        try:
            while True:
                timeout = args.interval
                if deadline is not None:
                    timeout = max(0.0, min(timeout, deadline - time.monotonic()))
                finished = done.wait(timeout)
                if deadline is not None and time.monotonic() >= deadline and not finished:
                    pipeline.stop()
                    done.wait(10)
                    finished = True
                if mode != "screen" or not finished:
                    _emit(out, monitor.view(finished=finished), mode, color, args.top)
                if finished:
                    break
        finally:
            if alt:
                out.write("\x1b[?25h\x1b[?1049l")
                out.flush()
    finally:
        for sig, handler in prev_handlers.items():
            signal.signal(sig, handler)
        if thread is not None:
            thread.join(timeout=10)
        if not replay:
            source.close()

    # 最後の合計(フロー表を閉じる前に取る)
    final = monitor.view(finished=True)
    if mode == "screen":
        print("\n".join(render_screen(final, width=shutil.get_terminal_size((100, 24)).columns, top=args.top, color=color)), file=out)
    elif mode == "json":
        print(render_json(final), file=out)
    else:
        print(render_plain(final), file=out)
    monitor.finish()
    out.flush()
    exc = error[0] if error else None
    if isinstance(exc, IpcError):
        print(f"エラー: agent との通信が途中で失敗しました: {exc}", file=sys.stderr)
        return 1
    if exc is not None:
        raise exc
    if final.pipeline.sink_errors:
        print(f"エラー: 解析で例外が起きました: {final.pipeline.sink_errors}", file=sys.stderr)
        return 1
    return 0


def _emit(out, view: LiveView, mode: str, color: bool, top: int) -> None:
    if mode == "screen":
        width = shutil.get_terminal_size((100, 24)).columns
        lines = render_screen(view, width=width, top=top, color=color)
        out.write("\x1b[H" + "".join(f"{line}\x1b[K\n" for line in lines) + "\x1b[J")
    elif mode == "json":
        out.write(render_json(view) + "\n")
    else:
        out.write(render_plain(view) + "\n")
    out.flush()


if __name__ == "__main__":
    sys.exit(main())
