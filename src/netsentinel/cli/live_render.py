"""`netsentinel live` の表示(純粋関数。端末・時計・スレッドに触らないので、そのままテストできる)。

入力は LiveView(ある瞬間の統計・健全性・フローの束)、出力は文字列の行。
  * render_screen: 端末向けの全画面(スパークライン、上位ホスト、上位フロー、DNS、警告)
  * render_plain:  1 回の更新 = 1 行(ログ・非端末向け)
  * render_json:   1 回の更新 = 1 行の JSON(他のツール向け)
パケットの内容由来の文字列(DNS の名前など)は、端末の制御文字を持ち込めないよう必ず `safe_text` を通す
(端末を乗っ取る ANSI エスケープ列を、DNS の名前に仕込まれる攻撃への備え)。
"""

from __future__ import annotations

import json
import unicodedata

from netsentinel.analysis.describe import proto_name
from netsentinel.core.models import HealthLevel, TopEntry
from netsentinel.service.monitor import MonitorView
from netsentinel.service.snapshot import RATE_WINDOW_S, recent_rate, view_to_dict
from netsentinel.service.snapshot import iso as _iso

_SPARK = "▁▂▃▄▅▆▇█"
_RESET, _BOLD = "\x1b[0m", "\x1b[1m"
_COLORS = {HealthLevel.OK: "\x1b[32m", HealthLevel.WARN: "\x1b[33m", HealthLevel.CRITICAL: "\x1b[31;1m"}
_LEVEL_TEXT = {HealthLevel.OK: "正常", HealthLevel.WARN: "注意", HealthLevel.CRITICAL: "異常"}


LiveView = MonitorView  # 以前の名前(Step 8)


# ---------------------------------------------------------------- 部品
def safe_text(text: str, limit: int = 80) -> str:
    """端末に出して安全な文字列にする: 制御文字・書式文字・未割り当て文字は '?' に、長すぎれば '…' で切る。"""
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        out.append("?" if cat[0] == "C" or cat in ("Zl", "Zp") else ch)
    result = "".join(out)
    return result if len(result) <= limit else result[:limit - 1] + "…"


def sparkline(values: list[float], width: int | None = None) -> str:
    """値を ▁〜█ の並びにする。0 は空白、正の値は最大値に対する割合で 8 段階(最小でも ▁ で、「ゼロでない」が見える)。"""
    if width is not None:
        values = values[-width:]
    peak = max(values, default=0)
    if peak <= 0:
        return " " * len(values)
    out = []
    for v in values:
        if v <= 0:
            out.append(" ")
        else:
            out.append(_SPARK[min(len(_SPARK) - 1, max(0, int(v / peak * (len(_SPARK) - 1) + 0.5)))])
    return "".join(out)


def fmt_count(n: float) -> str:
    return f"{int(n):,}"


def fmt_bits(bps: float) -> str:
    for unit, scale in (("Gbit/s", 1e9), ("Mbit/s", 1e6), ("kbit/s", 1e3)):
        if bps >= scale:
            return f"{bps / scale:.1f} {unit}"
    return f"{bps:.0f} bit/s"


def fmt_bytes(n: float) -> str:
    for unit, scale in (("GB", 1e9), ("MB", 1e6), ("kB", 1e3)):
        if n >= scale:
            return f"{n / scale:.1f} {unit}"
    return f"{int(n)} B"


def fmt_duration(seconds: float) -> str:
    s = int(seconds)
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def _paint(text: str, level: HealthLevel, color: bool) -> str:
    return f"{_COLORS[level]}{text}{_RESET}" if color else text


def _endpoint(addr: str, port: int) -> str:
    host = f"[{addr}]" if ":" in addr else addr
    return f"{host}:{port}" if port else host


def _top_lines(entries: tuple[TopEntry, ...], n: int, fmt, width: int, indent: str = "  ") -> list[str]:
    if not entries:
        return [f"{indent}(なし)"]
    lines = []
    for e in entries[:n]:
        approx = "≤" if e.error else " "  # error があるときは「最大でこの値」(上位集計が上限を超えて刈り込まれた)
        lines.append(f"{indent}{safe_text(e.key, width - 20):<{max(10, width - 20)}} {approx}{fmt(e.count):>10}")
    return lines


# ---------------------------------------------------------------- 画面
def render_screen(view: LiveView, *, width: int = 100, top: int = 5, color: bool = False) -> list[str]:
    width = max(60, width)
    st, h = view.stats, view.health
    total_pkts, total_bytes = st.totals.packets, st.totals.bytes
    pps, bps = recent_rate(st.seconds)
    rule = "─" * width
    level = _paint(f"健全性: {_LEVEL_TEXT[h.level]}({h.level.name})", h.level, color)
    title = f"NetSentinel live  {safe_text(view.source, 30)}  稼働 {fmt_duration(view.elapsed_s)}"
    if view.finished:
        title += "  [入力終了]"
    lines = [f"{_BOLD if color else ''}{title}{_RESET if color else ''}    {level}", rule]

    lines.append(f"通信量   {fmt_count(pps):>9} pkt/s  {fmt_bits(bps):>14}   (直近 {min(RATE_WINDOW_S, len(st.seconds))} 秒の平均)"
                 f"   合計 {fmt_count(total_pkts)} pkt / {fmt_bytes(total_bytes)}")
    spark_w = min(60, width - 22)
    pkts_series = [p.pps for p in st.seconds]
    lines.append(f"推移     {sparkline(pkts_series, spark_w)}  ← 直近 {min(spark_w, len(pkts_series))} 秒の pkt/s(最大 {fmt_count(max(pkts_series, default=0))})")
    t = st.totals
    if t.packets:
        parts = [(name, t_p) for name, t_p in (("TCP", t.tcp_packets), ("UDP", t.udp_packets), ("ICMP", t.icmp_packets),
                                              ("他の IP", t.other_ip_packets), ("非 IP", t.non_ip_packets))]
        lines.append("内訳     " + "  ".join(f"{n} {p / t.packets:.0%}" for n, p in parts if p)
                     + f"   向き: IN {fmt_count(t.packets_in)} / OUT {fmt_count(t.packets_out)} / 他 {fmt_count(t.packets_other)}")
    if t.anomalous_packets:
        lines.append(f"         異常な形のパケット(切れ・不正・フラグメント): {fmt_count(t.anomalous_packets)} 件")

    fs = view.flow_stats
    lines.append(f"フロー   活動中 {fmt_count(fs.flows_active)}(応答なし {fmt_count(fs.flows_unanswered)})  "
                 f"作成 {fmt_count(fs.flows_created)}  終了 {fmt_count(fs.exported)}  追い出し {fmt_count(fs.evicted)}")

    lines += ["", f"送信が多いホスト(直近 {st.top_window_s} 秒、バイト数)"]
    lines += _top_lines(st.top_sources, top, fmt_bytes, width)
    lines += ["受信が多いホスト(同上)"]
    lines += _top_lines(st.top_destinations, top, fmt_bytes, width)

    lines += ["", "大きいフロー(活動中、バイト数)"]
    if not view.top_flows:
        lines.append("  (なし)")
    for r in view.top_flows[:top]:
        text = (f"{proto_name(r.proto):<6} {_endpoint(r.client_ip, r.client_port)} → {_endpoint(r.server_ip, r.server_port)}")
        lines.append(f"  {text:<{max(10, width - 32)}} {fmt_bytes(r.bytes):>10}  {fmt_count(r.packets):>8} pkt  "
                     f"{r.tcp_state.name if r.tcp_state.value else ''}")

    d = st.dns
    if d.queries or d.responses or d.undecodable:
        lines += ["", f"DNS      問い合わせ {fmt_count(d.queries)}  応答 {fmt_count(d.responses)}  NXDOMAIN {fmt_count(d.nxdomain)}  "
                      f"SERVFAIL {fmt_count(d.servfail)}  (直近 {st.top_window_s} 秒: 問い合わせ {fmt_count(d.recent_queries)} / NXDOMAIN {fmt_count(d.recent_nxdomain)})"]
        lines += ["  よく引かれる名前"] + _top_lines(d.top_queries, top, fmt_count, width, "    ")
        if d.top_nxdomain:
            lines += ["  NXDOMAIN が多い名前"] + _top_lines(d.top_nxdomain, top, fmt_count, width, "    ")
        if d.undecodable:
            lines.append(f"  DNS として読めなかったもの: {fmt_count(d.undecodable)}")

    lines += ["", rule]
    lines.append(f"取りこぼし: 直近 {fmt_count(h.recent_drops)} 件({h.drop_ratio:.2%})/ 合計 {fmt_count(h.total_drops)} 件"
                 f"(カーネル {fmt_count(view.pipeline.source.kernel_drops)} / agent {fmt_count(view.pipeline.source.agent_drops)}"
                 f" / core キュー {fmt_count(view.pipeline.frames_dropped)})")
    for issue in h.issues:
        lines.append(_paint(f"  [{_LEVEL_TEXT[issue.level]}] {issue.message}", issue.level, color))
    if not h.issues:
        lines.append("  問題は見つかっていません")
    for note in view.notes:
        lines.append(f"  ※ {note}")
    return lines


# ---------------------------------------------------------------- 1 行 / JSON
def render_plain(view: LiveView) -> str:
    st, h = view.stats, view.health
    pps, bps = recent_rate(st.seconds)
    fs = view.flow_stats
    text = (f"{_iso(st.now_ns)} pkt/s={pps:.0f} bit/s={bps:.0f} packets={st.totals.packets} bytes={st.totals.bytes} "
            f"flows={fs.flows_active} drops_recent={h.recent_drops} drops_total={h.total_drops} health={h.level.name}")
    if h.issues:
        text += " issues=" + ",".join(i.code for i in h.issues)
    return text


def render_json(view: LiveView) -> str:
    return json.dumps(view_to_dict(view), ensure_ascii=False, separators=(",", ":"))
