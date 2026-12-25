"""pcap の記録・変換・確認コマンド(Step 5)。agent なしでも使える部分と、agent に接続する部分がある。

    # ファイルの要約(特権不要)
    python -m netsentinel.cli.pcaptool info capture.pcap

    # BPF 式で絞り込んで別ファイルに(特権不要。カーネルと同じ式を Python で実行する)
    python -m netsentinel.cli.pcaptool filter in.pcap out.pcapng -f "tcp port 443" --format pcapng

    # 1 行ずつ表示(tcpdump に似た形)。番号はファイル内の通し番号
    python -m netsentinel.cli.pcaptool show capture.pcap -f "tcp port 443" -n 20

    # N 番目のパケットを層ごとに詳しく表示(16 進ダンプつき)
    python -m netsentinel.cli.pcaptool detail capture.pcap 15

    # DNS の問い合わせ・応答だけを表示
    python -m netsentinel.cli.pcaptool dns capture.pcap

    # TLS の ClientHello(SNI・ALPN・版)を一覧表示。読めなかったものも理由つきで表示する
    python -m netsentinel.cli.pcaptool tls capture.pcap

    # フロー(通信の流れ)単位にまとめて表示。どのくらいの量が・誰と・どう終わったか
    python -m netsentinel.cli.pcaptool flows capture.pcap --sort bytes -n 20

    # agent 経由で記録(core 側は一般ユーザーのまま。agent は別ターミナルで sudo 起動しておく)
    python -m netsentinel.cli.pcaptool record -o cap/lan.pcap -i eth0 --snaplen 128 -f "not port 22" \
        --duration 60 --max-bytes 50000000 --max-files 10

録画ファイルには通信の内容が含まれうるので、0600(自分だけ読める)で作る。既存のファイルは上書きしない。
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import os
import signal
import sys
import threading
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from netsentinel.analysis import TlsEventSource, dissect, hexdump, parse_dns, summarize
from netsentinel.analysis.describe import describe_packet, format_dns, format_summary, format_time, proto_name
from netsentinel.bpf import FrameFilter
from netsentinel.core.errors import AgentError, DnsError, FilterError, IpcError, NetSentinelError, PcapError
from netsentinel.core.models import TLS_OK, TLS_STATUS_NAMES, FrameBatch, TlsEvent
from netsentinel.core.models import Direction, FlowRecord
from netsentinel.core.models.packet import F_LATER_FRAGMENT, PROTO_TCP, PROTO_UDP
from netsentinel.flow import FlowConfig, FlowTable, ListExporter
from netsentinel.ipc.client import IpcFrameSource
from netsentinel.pcap import PcapFileSource, PcapReader, PcapSink
from netsentinel.pipeline import Pipeline, PipelineStats

DEFAULT_RUN_DIR = "/run/netsentinel"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    try:
        return args.func(args)
    except (PcapError, FilterError) as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:  # `pcaptool show … | head` のように、読み手が先に閉じた。エラーではない
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())  # 終了時の flush で再度失敗しないように
        except (OSError, ValueError):
            pass
        return 0
    except OSError as exc:  # ファイルが無い・権限が無い等。トレースバックではなく、原因が分かる 1 行にする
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pcaptool", description="pcap の記録・変換・確認")
    sub = parser.add_subparsers(dest="command", required=True)

    info = sub.add_parser("info", help="pcap / pcapng ファイルの要約を表示する")
    info.add_argument("file", type=Path)
    info.set_defaults(func=cmd_info)

    show = sub.add_parser("show", help="パケットを1行ずつ表示する(tcpdump に似た形)")
    show.add_argument("file", type=Path)
    show.add_argument("-f", "--filter", dest="expression", default="", help="BPF 式で絞り込む")
    show.add_argument("-n", "--count", type=int, default=None, help="表示する行数の上限(超えたら読むのをやめる)")
    show.set_defaults(func=cmd_show)

    detail = sub.add_parser("detail", help="N 番目のパケットを層ごとに詳しく表示する(16 進ダンプつき)")
    detail.add_argument("file", type=Path)
    detail.add_argument("number", type=int, help="パケット番号(show で表示される通し番号、1 から)")
    detail.set_defaults(func=cmd_detail)

    dns = sub.add_parser("dns", help="DNS(UDP 53 / mDNS 5353)の問い合わせ・応答を表示する")
    dns.add_argument("file", type=Path)
    dns.add_argument("-n", "--count", type=int, default=None, help="表示するメッセージ数の上限")
    dns.set_defaults(func=cmd_dns)

    tls = sub.add_parser("tls", help="TLS の ClientHello(SNI・ALPN・版・暗号スイート数)を一覧表示する(読めなかったものも理由つきで)")
    tls.add_argument("file", type=Path)
    tls.add_argument("-n", "--count", type=int, default=None, help="表示する件数の上限")
    tls.add_argument("--ok-only", action="store_true", help="読めたものだけ表示する")
    tls.set_defaults(func=cmd_tls)

    flows = sub.add_parser("flows", help="フロー(5-tuple ごとの通信の流れ)にまとめて表示する")
    flows.add_argument("file", type=Path)
    flows.add_argument("-f", "--filter", dest="expression", default="", help="BPF 式で絞り込む")
    flows.add_argument("-n", "--count", type=int, default=None, help="表示するフロー数の上限(並べ替えの後)")
    flows.add_argument("--sort", choices=["start", "bytes", "packets", "duration"], default="start")
    flows.add_argument("--json", action="store_true", help="1 フロー 1 行の JSON(JSON Lines)で標準出力へ")
    flows.add_argument("--idle", type=float, default=None, help="無通信でフローを終えるまでの秒数(TCP・UDP とも。既定は TCP 300 / その他 60)")
    flows.add_argument("--active-timeout", type=float, default=None, help="長いフローを区切る秒数(既定 1800)")
    flows.add_argument("--loopback-iface", action="append", default=[], metavar="NAME",
                       help="この名前のインターフェースの IN 方向を捨てる。lo は同じパケットが IN と OUT で 2 回見えるため"
                            "(pcapng のみ。classic pcap には方向が無い)。繰り返し指定できる")
    flows.set_defaults(func=cmd_flows)

    flt = sub.add_parser("filter", help="BPF 式に合うフレームだけを別ファイルに書き出す")
    flt.add_argument("input", type=Path)
    flt.add_argument("output", type=Path)
    flt.add_argument("-f", "--filter", dest="expression", default="", help='例: "tcp port 443 and not host 10.0.0.1"')
    flt.add_argument("--format", choices=["pcap", "pcapng"], default="pcap")
    flt.add_argument("--snaplen", type=int, default=262144, help="保存する最大バイト数(超えた分は切り捨てる)")
    flt.set_defaults(func=cmd_filter)

    rec = sub.add_parser("record", help="agent からフレームを受け取り、ファイルに保存する")
    rec.add_argument("-o", "--output", type=Path, required=True,
                     help="出力ファイル。--max-bytes を使うと lan-00001.pcap のように連番になる")
    rec.add_argument("-i", "--iface", required=True, help="agent が許可しているインターフェース名")
    rec.add_argument("-f", "--filter", dest="expression", default=None, help="BPF 式(agent が組み立ててカーネルに渡す)")
    rec.add_argument("--snaplen", type=int, default=None, help="1フレームあたりの取得バイト数(agent の既定を使うなら省略)")
    rec.add_argument("--run-dir", type=Path, default=Path(os.environ.get("NETSENTINEL_RUN_DIR", DEFAULT_RUN_DIR)))
    rec.add_argument("--agent-uid", type=int, action="append", dest="agent_uids",
                     help="agent を動かしているユーザーの uid(複数可。既定: root と自分自身)")
    rec.add_argument("--format", choices=["pcap", "pcapng"], default="pcap",
                     help="pcapng ならインターフェース名と方向(IN/OUT)も保存される")
    rec.add_argument("--count", type=int, default=None, help="このフレーム数を超えたら終了(バッチ単位なので少し超える)")
    rec.add_argument("--duration", type=float, default=None, help="この秒数で終了")
    rec.add_argument("--max-bytes", type=int, default=None, help="1ファイルの上限バイト数(超えたら次のファイルへ)")
    rec.add_argument("--max-files", type=int, default=None, help="残すファイル数(古いものから削除)。--max-bytes が必要")
    rec.set_defaults(func=cmd_record)
    return parser


# ---------------------------------------------------------------- info


def cmd_info(args: argparse.Namespace) -> int:
    count = cap_bytes = wire_bytes = 0
    first_ts = last_ts = None
    link_types: Counter[str] = Counter()
    directions: Counter[str] = Counter()
    ifaces: Counter[str] = Counter()
    with PcapReader(args.file) as reader:
        for frame in reader:
            count += 1
            cap_bytes += frame.cap_len
            wire_bytes += frame.wire_len
            first_ts = frame.ts_ns if first_ts is None else min(first_ts, frame.ts_ns)
            last_ts = frame.ts_ns if last_ts is None else max(last_ts, frame.ts_ns)
            link_types[frame.link_type.name] += 1
            directions[frame.direction.name] += 1
            if frame.iface:
                ifaces[frame.iface] += 1
        fmt_line = reader.format + (f"({'ナノ秒' if reader.nanosecond else 'マイクロ秒'}, snaplen={reader.snaplen})"
                                    if reader.format == "pcap" else "")
        print(f"ファイル     : {args.file}")
        print(f"形式         : {fmt_line}")
        print(f"フレーム数   : {count}")
        print(f"サイズ       : 保存 {cap_bytes} B / 元 {wire_bytes} B"
              + (f"(切り詰め {wire_bytes - cap_bytes} B)" if wire_bytes > cap_bytes else ""))
        if first_ts is not None and last_ts is not None:
            print(f"期間         : {_iso(first_ts)} 〜 {_iso(last_ts)}({(last_ts - first_ts) / 1e9:.3f} 秒)")
        print(f"リンク層     : {dict(link_types) or '-'}")
        if reader.format == "pcapng":
            print(f"方向         : {dict(directions)}")
            print(f"インターフェース: {dict(ifaces) or '-'}")
        if reader.skipped:
            print(f"読み飛ばし   : {reader.skipped} フレーム(未対応のリンク層など)")
        if reader.truncated:
            print("注意         : ファイルの末尾が途中で切れています(キャプチャが中断された可能性)。読めた分だけを集計しました")
    return 0


def _iso(ts_ns: int) -> str:
    return datetime.fromtimestamp(ts_ns / 1e9, tz=UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"


# ---------------------------------------------------------------- show / detail / dns


def cmd_show(args: argparse.Namespace) -> int:
    if args.count is not None and args.count < 1:
        raise PcapError("-n は 1 以上にしてください")
    frame_filter = FrameFilter(args.expression) if args.expression else None
    by_proto: Counter[str] = Counter()
    talkers: Counter[tuple[str, str]] = Counter()
    anomalies: Counter[str] = Counter()
    seen = shown = total_bytes = 0
    with PcapReader(args.file) as reader:
        for number, frame in enumerate(reader, start=1):
            seen = number
            if frame_filter is not None and not frame_filter(frame):
                continue
            s = summarize(frame)
            shown += 1
            total_bytes += s.wire_len
            by_proto[proto_name(s.proto) if s.ip_version else ("ARP" if s.arp_op else "その他")] += 1
            if s.ip_version:
                talkers[(s.src_ip, s.dst_ip)] += s.wire_len
            if s.is_anomalous:
                anomalies["切れ/不正"] += 1
            print(f"{number:>6}  {format_summary(s)}")
            if args.count is not None and shown >= args.count:
                break
        truncated_file = reader.truncated
    print(f"--- {shown} パケット表示({seen} 件目まで確認)、{total_bytes} バイト", file=sys.stderr)
    if by_proto:
        print("    プロトコル別: " + ", ".join(f"{k} {v}" for k, v in by_proto.most_common()), file=sys.stderr)
    for (src, dst), size in talkers.most_common(3):
        print(f"    通信量の多い組: {src} > {dst}  {size} バイト", file=sys.stderr)
    if anomalies:
        print(f"    注意: 途中で切れた/形式の不正なパケットが {anomalies['切れ/不正']} 件", file=sys.stderr)
    if truncated_file:
        print("    注意: ファイルの末尾が途中で切れています", file=sys.stderr)
    return 0


def cmd_detail(args: argparse.Namespace) -> int:
    if args.number < 1:
        raise PcapError("パケット番号は 1 以上にしてください")
    with PcapReader(args.file) as reader:
        for number, frame in enumerate(reader, start=1):
            if number == args.number:
                break
        else:
            raise PcapError(f"パケット {args.number} はありません(全 {reader.frames} 件)")
    packet = dissect(frame)
    print(f"パケット {number}: {format_summary(packet.summary)}")
    print(f"フレーム長 {frame.wire_len} バイト(保存 {frame.cap_len} バイト)\n")
    for line in describe_packet(packet):
        print(line)
    print("\n" + hexdump(frame.data))
    return 0


DNS_PORTS = (53, 5353)


def cmd_dns(args: argparse.Namespace) -> int:
    shown = skipped_tcp = undecodable = 0
    with PcapReader(args.file) as reader:
        for number, frame in enumerate(reader, start=1):
            s = summarize(frame)
            if not (s.ip_version and (s.sport in DNS_PORTS or s.dport in DNS_PORTS)):
                continue
            if s.proto == PROTO_TCP:
                skipped_tcp += 1
                continue
            if s.proto != PROTO_UDP or not s.payload_off or s.flags & F_LATER_FRAGMENT:  # 断片の途中
                continue
            try:
                message = parse_dns(frame.data[s.payload_off:s.payload_off + s.payload_len])
            except DnsError:
                undecodable += 1
                continue
            print(f"{number:>6}  {format_time(s.ts_ns)} {s.src_ip}:{s.sport} > {s.dst_ip}:{s.dport}")
            for line in format_dns(message):
                print(line)
            shown += 1
            if args.count is not None and shown >= args.count:
                break
    print(f"--- DNS メッセージ {shown} 件", file=sys.stderr)
    if skipped_tcp:
        print(f"    TCP 上の DNS {skipped_tcp} パケットは未対応(TCP の再構築が必要)", file=sys.stderr)
    if undecodable:
        print(f"    DNS として読めなかったもの {undecodable} 件", file=sys.stderr)
    return 0


# ---------------------------------------------------------------- tls

_TLS_VERSIONS = {0x0304: "1.3", 0x0303: "1.2", 0x0302: "1.1", 0x0301: "1.0", 0x0300: "SSL3"}
TLS_BATCH = 256


def _is_grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def _addr(raw: bytes) -> str:
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return raw.hex()


def format_tls_event(e: TlsEvent) -> str:
    head = f"{format_time(e.ts_ns)} {_endpoint(_addr(e.src), e.sport)} > {_endpoint(_addr(e.dst), e.dport)}"
    h = e.hello
    if e.status != TLS_OK or h is None:
        return f"{head}  ClientHello を読めませんでした: {TLS_STATUS_NAMES.get(e.status, e.status)}"
    real = [v for v in h.versions if not _is_grease(v)]
    ver = _TLS_VERSIONS.get(max(real) if real else h.version, f"0x{max(real) if real else h.version:04x}")
    parts = [f"TLS {ver}", f"ja4={e.ja4}", f"sni={h.sni or '-'}", f"alpn={','.join(h.alpn) or '-'}",
             f"ciphers={len([c for c in h.ciphers if not _is_grease(c)])}", f"ext={len(h.extensions)}"]
    if h.ech:
        parts.append("ech")
    if e.segments > 1:
        parts.append(f"{e.segments}セグメント")
    if h.issues:
        parts.append("注意: " + "; ".join(h.issues))
    return f"{head}  " + " ".join(parts)


def cmd_tls(args: argparse.Namespace) -> int:
    source = TlsEventSource()
    shown = 0
    done = False

    def emit(events: tuple[TlsEvent, ...]) -> bool:
        nonlocal shown
        for e in events:
            if args.ok_only and e.status != TLS_OK:
                continue
            print(format_tls_event(e))
            shown += 1
            if args.count is not None and shown >= args.count:
                return True
        return False

    with PcapReader(args.file) as reader:
        frames: list = []
        for frame in reader:
            frames.append(frame)
            if len(frames) >= TLS_BATCH:
                done = emit(source.events(frames, [summarize(f) for f in frames]))
                frames = []
                if done:
                    break
        if not done and frames:
            done = emit(source.events(frames, [summarize(f) for f in frames]))
    if not done:
        emit(source.finish())  # 続きが来なかったもの
    c = source.counters
    print(f"--- ClientHello {c.ok} 件を読みました(うち {c.reassembled} 件は分割を並べ直したもの)", file=sys.stderr)
    lost = [(n, getattr(c, n)) for n in ("truncated", "undecodable", "too_large", "incomplete", "dropped_full", "dropped_ooo") if getattr(c, n)]
    if lost:
        print("    読めなかったもの: " + ", ".join(f"{n} {v}" for n, v in lost)
              + (" (truncated は録画の snaplen が小さいためです)" if c.truncated else ""), file=sys.stderr)
    return 0


# ---------------------------------------------------------------- flows


def _endpoint(addr: str, port: int) -> str:
    host = f"[{addr}]" if ":" in addr else addr
    return f"{host}:{port}" if port else host


def cmd_flows(args: argparse.Namespace) -> int:
    if args.count is not None and args.count < 1:
        raise PcapError("-n は 1 以上にしてください")
    overrides: dict[str, float] = {}
    if args.idle is not None:
        overrides.update(tcp_idle_timeout_s=args.idle, other_idle_timeout_s=args.idle)
    if args.active_timeout is not None:
        overrides["active_timeout_s"] = args.active_timeout
    try:
        config = FlowConfig(**overrides)
    except ValueError as exc:
        raise PcapError(str(exc)) from exc
    frame_filter = FrameFilter(args.expression) if args.expression else None
    loopback = set(args.loopback_iface)
    exporter = ListExporter()
    table = FlowTable([exporter], config)
    read = dropped_in = 0
    pending: list = []  # 期限切れの確認(sweep)はバッチの区切りで走るので、実運用と同じく束ねて渡す
    with PcapReader(args.file) as reader:
        for frame in reader:
            read += 1
            if frame_filter is not None and not frame_filter(frame):
                continue
            if frame.direction == Direction.IN and frame.iface in loopback:
                dropped_in += 1
                continue
            pending.append(summarize(frame))
            if len(pending) >= 256:
                table.on_packets((), pending)
                pending = []
        truncated_file = reader.truncated
    if pending:
        table.on_packets((), pending)
    table.close()  # 残りのフローを SHUTDOWN として出力する
    records = exporter.records
    keys = {"start": lambda r: (r.start_ns, r.flow_id, r.segment), "bytes": lambda r: -r.bytes,
            "packets": lambda r: -r.packets, "duration": lambda r: -(r.end_ns - r.start_ns)}
    records.sort(key=keys[args.sort])
    shown = records[:args.count] if args.count is not None else records
    if args.json:
        import json
        for r in shown:
            print(json.dumps(r.to_dict(), ensure_ascii=False, separators=(",", ":")))
    else:
        for r in shown:
            print(_format_flow(r))
    stats = table.stats()
    print(f"--- フロー {len(records)} 件(表示 {len(shown)})、パケット {stats.packets}(読んだ {read} 件)", file=sys.stderr)
    reasons = ", ".join(f"{k} {v}" for k, v in stats.exported_by_reason.items())
    print(f"    終了理由: {reasons or '-'}", file=sys.stderr)
    unanswered = sum(1 for r in records if not r.answered)
    if unanswered:
        print(f"    応答を見なかったフロー: {unanswered} 件(片方向だけ見えている、またはスキャン)", file=sys.stderr)
    if stats.midstream:
        print(f"    開始(SYN)を見ていない TCP フロー: {stats.midstream} 件(client / server は推定)", file=sys.stderr)
    if stats.ignored_non_ip or dropped_in:
        print(f"    フローにしなかったもの: IP 以外 {stats.ignored_non_ip}、lo の IN 側 {dropped_in}", file=sys.stderr)
    if stats.evicted:
        print(f"    注意: テーブルが満杯で {stats.evicted} 件を追い出しました", file=sys.stderr)
    if truncated_file:
        print("    注意: ファイルの末尾が途中で切れています", file=sys.stderr)
    return 0


def _format_flow(r: FlowRecord) -> str:
    seg = f"#{r.segment}" if r.segment else ""
    reason = r.end_reason.name if r.end_reason else "-"
    state = r.tcp_state.name if r.tcp_state.value else ""
    mid = "?" if r.midstream else ""
    vlan = f" vlan {r.vlan}" if r.vlan >= 0 else ""
    return (f"{r.flow_id:>5}{seg:<3} {format_time(r.start_ns)} {r.duration_s:>8.3f}s {proto_name(r.proto):<6}"
            f" {_endpoint(r.client_ip, r.client_port)} > {_endpoint(r.server_ip, r.server_port)}{vlan}"
            f"  →{r.c2s_packets}p/{r.c2s_bytes}B ←{r.s2c_packets}p/{r.s2c_bytes}B"
            f"  {state}{mid} {reason}".rstrip())


# ---------------------------------------------------------------- filter


def cmd_filter(args: argparse.Namespace) -> int:
    frame_filter = FrameFilter(args.expression)  # 式の誤りは、ファイルを開く前に FilterError で分かる
    source = PcapFileSource(args.input, frame_filter=frame_filter)
    sink = PcapSink(args.output, file_format=args.format, snaplen=args.snaplen)
    try:
        stats = Pipeline(source, [sink], overflow="block").run()  # ファイル変換は、1フレームも落とさない(block)
    finally:
        truncated, skipped, dropped_by_filter = source.reader.truncated, source.reader.skipped, source.filtered_out
        source.close()
    print(f"入力 {args.input}: 読んだ {stats.frames_in + dropped_by_filter} / 一致 {stats.frames_in} / 除外 {dropped_by_filter}")
    print(f"出力 {sink.current_path or '(一致するフレームがなかったので、ファイルは作っていません)'}: {sink.frames_written} フレーム")
    if skipped:
        print(f"注意: 未対応のリンク層のフレームを {skipped} 件読み飛ばしました")
    if truncated:
        print("注意: 入力の末尾が途中で切れていました。読めた分だけを処理しました")
    if stats.sink_errors:  # パイプラインは sink の失敗を隔離して続行する。CLI では、失敗は失敗として報告する
        print(f"エラー: 出力の書き込みに失敗しました: {stats.sink_errors}", file=sys.stderr)
        return 1
    return 0


# ---------------------------------------------------------------- record


class _CountLimit:
    """FrameSink: 指定数を超えたらパイプラインを止める(何も保存はしない)。"""

    def __init__(self, limit: int) -> None:
        self.limit, self.seen = limit, 0
        self.pipeline: Pipeline | None = None

    def handle(self, batch: FrameBatch) -> None:
        self.seen += len(batch.frames)
        if self.seen >= self.limit and self.pipeline is not None:
            self.pipeline.stop()

    def close(self) -> None:
        return None


def cmd_record(args: argparse.Namespace) -> int:
    for name in ("count", "duration"):
        value = getattr(args, name)
        if value is not None and value <= 0:
            raise PcapError(f"--{name} は正の数にしてください")
    sink = PcapSink(args.output, file_format=args.format, max_bytes_per_file=args.max_bytes, max_files=args.max_files)
    agent_uids = frozenset(args.agent_uids) if args.agent_uids else None
    source = IpcFrameSource(args.run_dir, agent_uids=agent_uids)
    limiter = _CountLimit(args.count) if args.count else None
    sinks = [sink] + ([limiter] if limiter else [])
    timer: threading.Timer | None = None
    previous_handlers: dict[int, object] = {}
    try:
        source.connect()
        source.start(args.iface, snaplen=args.snaplen, bpf_filter=args.expression)
        pipeline = Pipeline(source, sinks, overflow="drop", stopper=source.stop)
        if limiter:
            limiter.pipeline = pipeline
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[sig] = signal.signal(sig, lambda _s, _f: pipeline.stop())
        if args.duration:
            timer = threading.Timer(args.duration, pipeline.stop)
            timer.daemon = True
            timer.start()
        print(f"記録を開始しました: iface={args.iface} → {args.output}(Ctrl-C で終了)", flush=True)
        error: IpcError | None = None
        try:
            stats = pipeline.run()
        except IpcError as exc:  # agent が落ちた等。そこまでの分は保存・集計する
            error, stats = exc, pipeline.stats()
    finally:
        if timer:
            timer.cancel()
        for sig, handler in previous_handlers.items():  # 呼び出し元(テストなど)のハンドラを壊さない
            signal.signal(sig, handler)  # type: ignore[arg-type]
        source.close()
    _print_record_summary(sink, stats, pipeline.stop_result)
    if error is not None:
        print(f"エラー: agent との通信が途中で失敗しました: {error}", file=sys.stderr)
        return 1
    if stats.sink_errors:
        print(f"エラー: 保存に失敗しました: {stats.sink_errors}", file=sys.stderr)
        return 1
    return 0


def _print_record_summary(sink: PcapSink, stats: PipelineStats, agent_status: object) -> None:
    print(f"保存: {sink.frames_written} フレーム → {len(sink.paths)} ファイル"
          + (f"(古い {sink.files_deleted} ファイルは削除)" if sink.files_deleted else ""))
    for path in sink.paths:
        print(f"  {path}")
    kernel = getattr(agent_status, "kernel_drops", stats.source.kernel_drops)
    agent = getattr(agent_status, "agent_drops", stats.source.agent_drops)
    print(f"取りこぼし: カーネル {kernel} / agent {agent} / core キュー {stats.frames_dropped}")
    if kernel + agent + stats.frames_dropped:
        print("警告: 取りこぼしがあります。フィルタで対象を絞る、--snaplen を小さくする、などを検討してください")
    if stats.sink_errors:
        print(f"警告: 保存先でエラーがありました: {stats.sink_errors}")


if __name__ == "__main__":
    sys.exit(main())
