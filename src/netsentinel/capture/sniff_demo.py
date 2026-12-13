"""動作確認用の最小CLI: 指定したインターフェースから数フレーム取得して表示する。

    sudo .venv/bin/python -m netsentinel.capture.sniff_demo eth0 -n 10
    sudo .venv/bin/python -m netsentinel.capture.sniff_demo eth0 --filter "tcp port 443"

    # 命令列を見るだけなら特権は不要(カーネルには取り付けない)
    python -m netsentinel.capture.sniff_demo eth0 --filter "udp port 53" --dump-filter

解析(Step 6)はまだないので、先頭バイトの16進表示だけを出す。
製品の CLI は Step 7 で作る。これは Step 3 の確認専用で、後で消してよい。
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime

from netsentinel.bpf import compile_filter, format_program
from netsentinel.capture.engines import AfPacketEngine
from netsentinel.capture.interfaces_list import get_interface
from netsentinel.core.errors import CaptureError, CapturePermissionError, FilterError
from netsentinel.core.models import LinkType

HEX_BYTES = 32


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AF_PACKET の動作確認")
    parser.add_argument("interface", help="例: eth0, lo")
    parser.add_argument("-n", "--count", type=int, default=10, help="表示するフレーム数(既定 10)")
    parser.add_argument("--snaplen", type=int, default=256, help="1フレームあたりの取得バイト数(既定 256)")
    parser.add_argument("--timeout", type=float, default=10.0, help="全体の待ち時間(秒、既定 10)")
    parser.add_argument("-f", "--filter", dest="bpf_filter", default=None,
                        help='フィルタ式。例: "tcp and port 443", "not host 10.0.0.1"')
    parser.add_argument("--dump-filter", action="store_true",
                        help="フィルタの BPF 命令列を表示して終了する(特権不要)")
    args = parser.parse_args(argv)

    try:
        if args.dump_filter:
            return _dump_filter(args.interface, args.bpf_filter or "", args.snaplen)
        return _capture(args)
    except CapturePermissionError as exc:
        print(f"権限エラー: {exc}", file=sys.stderr)
        return 1
    except FilterError as exc:
        print(f"フィルタエラー: {exc}", file=sys.stderr)
        return 1
    except CaptureError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1


def _dump_filter(interface: str, expression: str, snaplen: int) -> int:
    info = get_interface(interface)
    link_type = info.link_type if info is not None and info.link_type is not None else LinkType.ETHERNET
    program = compile_filter(expression, link_type=link_type, snaplen=snaplen)
    print(f"# link_type={link_type.name} snaplen={snaplen} filter={expression!r} ({len(program)} 命令)")
    print(format_program(program))
    return 0


def _capture(args: argparse.Namespace) -> int:
    with AfPacketEngine(args.interface, snaplen=args.snaplen, bpf_filter=args.bpf_filter) as engine:
        filter_note = f" filter={args.bpf_filter!r}" if args.bpf_filter else ""
        print(
            f"{args.interface}: snaplen={args.snaplen} rcvbuf={engine.rcvbuf_bytes}{filter_note} "
            f"(最大 {args.count} フレーム / {args.timeout:g} 秒。Ctrl+C で終了)"
        )
        deadline = time.monotonic() + args.timeout
        shown = 0
        try:
            while shown < args.count and (remaining := deadline - time.monotonic()) > 0:
                frame = engine.recv(timeout=min(remaining, 0.5))
                if frame is None:
                    continue
                shown += 1
                ts = datetime.fromtimestamp(frame.ts_ns / 1e9).strftime("%H:%M:%S.%f")
                cut = " TRUNC" if frame.wire_len > frame.cap_len else ""
                print(
                    f"{ts} {frame.iface} {frame.direction.name:<5} "
                    f"wire={frame.wire_len} cap={frame.cap_len}{cut} "
                    f"{frame.data[:HEX_BYTES].hex()}"
                )
        except KeyboardInterrupt:
            print()
        s = engine.stats()
        print(f"受信 {s.frames_delivered} / カーネル観測 {s.kernel_seen} / カーネルdrop {s.kernel_drops}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
