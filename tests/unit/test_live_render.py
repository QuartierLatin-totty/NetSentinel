"""live の表示(純粋関数): スパークライン・書式・画面・1 行・JSON。端末の制御列を DNS 名などから持ち込ませないこと。"""

from __future__ import annotations

import json
import re
from dataclasses import replace

import pytest
from flow_builders import handshake, pkt
from test_stats_traffic import ps

from netsentinel.cli.live import LiveMonitor
from netsentinel.cli.live_render import (
    LiveView,
    fmt_bits,
    fmt_bytes,
    fmt_count,
    fmt_duration,
    recent_rate,
    render_json,
    render_plain,
    render_screen,
    safe_text,
    sparkline,
)
from netsentinel.core.models import Counters, DnsSnapshot, HealthLevel, TopEntry, TrafficPoint
from netsentinel.core.models.stats import HealthIssue, HealthReport

NS = 1_000_000_000
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def test_sparkline_scales_and_marks_zero_as_blank() -> None:
    assert sparkline([0, 0, 0]) == "   " and sparkline([]) == ""
    assert sparkline([0, 1, 4, 8]) == " ▂▅█"
    assert sparkline([5, 5, 5]) == "███"
    s = sparkline([1, 1000])
    assert s[0] == "▁" and s[1] == "█"  # 小さくてもゼロでなければ見える
    assert sparkline([1, 2, 3, 4, 5], width=2) == sparkline([4, 5])  # 幅を超える分は古い方を捨てる
    assert sparkline([-1, 2]) == " █"  # 負の値(来ない想定)でも壊れない


@pytest.mark.parametrize("text,expected", [
    ("plain.example.com", "plain.example.com"), ("日本語.example", "日本語.example"),
    ("a\x1b[2Jb", "a?[2Jb"), ("x\ny\rz\x00", "x?y?z?"), ("\x9b31m", "?31m"), ("a‮b", "a?b"), ("a b", "a?b")])
def test_safe_text_replaces_control_format_and_separator_characters(text: str, expected: str) -> None:
    assert safe_text(text) == expected


def test_safe_text_truncates_with_ellipsis() -> None:
    assert safe_text("a" * 100, 10) == "a" * 9 + "…" and safe_text("a" * 10, 10) == "a" * 10


def test_formatters() -> None:
    assert fmt_count(1234567) == "1,234,567" and fmt_count(0) == "0"
    assert fmt_bits(0) == "0 bit/s" and fmt_bits(999) == "999 bit/s" and fmt_bits(1500) == "1.5 kbit/s"
    assert fmt_bits(1000) == "1.0 kbit/s" and fmt_bits(1e6) == "1.0 Mbit/s" and fmt_bits(1e9) == "1.0 Gbit/s"  # 境界ちょうど
    assert fmt_bits(2_500_000) == "2.5 Mbit/s" and fmt_bits(3e9) == "3.0 Gbit/s"
    assert fmt_bytes(999) == "999 B" and fmt_bytes(1000) == "1.0 kB" and fmt_bytes(2_500_000) == "2.5 MB" and fmt_bytes(4e9) == "4.0 GB"
    assert fmt_duration(0) == "00:00:00" and fmt_duration(3725.9) == "01:02:05" and fmt_duration(90061) == "25:01:01"


def test_recent_rate_averages_the_last_n_finished_seconds() -> None:
    pts = tuple(TrafficPoint(i * NS, 1, Counters(packets_in=i, bytes_in=i * 100)) for i in range(10))
    pps, bps = recent_rate(pts, 5)  # 5..9 の平均
    assert pps == 7 and bps == 7 * 100 * 8
    assert recent_rate((), 5) == (0.0, 0.0)
    assert recent_rate(pts[:2], 5) == (0.5, 0.5 * 100 * 8)  # 本数が足りないときは、ある分の平均


def build_view(**kw) -> LiveView:
    m = LiveMonitor("eth0", wall_clock=False, **kw)
    m.flow.on_packets((), [*handshake(1.0), pkt(1.5, "10.0.0.1", 50000, "10.0.0.2", 443, flags=0x10, payload=1400, wire=1454)])
    m.traffic.on_packets((), [ps(1.0 + i / 10, src="10.0.0.1", dst="10.0.0.2", wire=100 + i) for i in range(20)])
    return m.view()


def test_screen_shows_every_section() -> None:
    text = "\n".join(render_screen(build_view(), width=100))
    for needle in ("NetSentinel live", "eth0", "健全性: 正常", "通信量", "推移", "内訳", "TCP", "フロー", "活動中",
                   "送信が多いホスト", "10.0.0.1", "受信が多いホスト", "10.0.0.2", "大きいフロー", "10.0.0.1:50000 → 10.0.0.2:443",
                   "取りこぼし", "問題は見つかっていません"):
        assert needle in text, needle
    assert "DNS" not in text  # DNS が無いときは節ごと出さない


def test_screen_lists_health_issues_and_dns() -> None:
    v = build_view()
    dns = DnsSnapshot(queries=3, responses=2, nxdomain=1, top_queries=(TopEntry("a.example.com", 3),),
                      top_nxdomain=(TopEntry("x.evil", 9, 4),), recent_queries=3, recent_nxdomain=1)
    health = HealthReport(HealthLevel.CRITICAL, (HealthIssue(HealthLevel.CRITICAL, "drops", "取りこぼし発生"),
                                                   HealthIssue(HealthLevel.WARN, "silent", "静か")), 12, 100, 0.107, 55)
    v2 = replace(v, stats=replace(v.stats, dns=dns), health=health, finished=True, notes=("メモ",))
    text = "\n".join(render_screen(v2))
    assert "異常(CRITICAL)" in text and "[異常] 取りこぼし発生" in text and "[注意] 静か" in text and "10.7" in text
    assert "DNS" in text and "NXDOMAIN が多い名前" in text and "≤" in text  # error 付き = 「最大でこの値」の目印
    assert "x.evil" in text and "入力終了" in text and "※ メモ" in text


def test_hostile_strings_cannot_inject_terminal_escapes() -> None:
    v = build_view()
    evil = "\x1b[2J\x1b]0;pwned\x07\x1b[31mred"
    dns = DnsSnapshot(queries=1, top_queries=(TopEntry(evil, 1),), top_nxdomain=(TopEntry(evil, 1),))
    v2 = replace(v, source=evil, top_flows=(), stats=replace(v.stats, dns=dns, top_sources=(TopEntry(evil, 5),)))
    plain = "\n".join(render_screen(v2, color=False))
    assert "\x1b" not in plain and "\x07" not in plain
    colored = "\n".join(render_screen(v2, color=True))
    assert "\x1b" not in ANSI.sub("", colored)  # 色の指定(自分で付けたもの)を除いたら、制御文字は 1 つも残らない
    assert "\x1b" in colored  # color=True では実際に色が付く


def test_screen_respects_width_for_long_keys() -> None:
    v = build_view()
    long = "h" * 300
    v2 = replace(v, top_flows=(), stats=replace(v.stats, top_sources=(TopEntry(long, 99),)))
    lines = render_screen(v2, width=80)
    row = next(line for line in lines if line.lstrip().startswith("hhh"))
    assert len(row) <= 80 and "…" in row


def test_plain_is_one_line_and_json_is_one_valid_document() -> None:
    v = build_view()
    plain = render_plain(v)
    assert "\n" not in plain and "health=OK" in plain and "packets=20" in plain and "flows=1" in plain and plain.startswith("1970-01-01T00:00:0")
    line = render_json(v)
    assert "\n" not in line
    doc = json.loads(line)
    assert doc["source"] == "eth0" and doc["health"]["level"] == "OK" and doc["stats"]["totals"]["packets_out"] == 20
    assert doc["flows"]["active"] == 1 and doc["flows"]["top"][0]["server_port"] == 443
    assert set(doc) >= {"time", "rate", "pipeline", "analysis", "finished"}


def test_plain_lists_issue_codes() -> None:
    v = build_view()
    h = HealthReport(HealthLevel.WARN, (HealthIssue(HealthLevel.WARN, "drops", "x"), HealthIssue(HealthLevel.WARN, "silent", "y")))
    v2 = replace(v, health=h)
    assert render_plain(v2).endswith("health=WARN issues=drops,silent")


def test_top_lists_are_limited_to_n_rows() -> None:
    v = build_view()
    many = tuple(TopEntry(f"10.1.0.{i}", 1000 - i) for i in range(1, 9))
    flows = tuple(v.top_flows[0] for _ in range(8))
    v2 = replace(v, top_flows=flows, stats=replace(v.stats, top_sources=many, top_destinations=many))
    lines = render_screen(v2, top=3)
    assert sum(1 for line in lines if line.lstrip().startswith("10.1.0.")) == 6  # 送信 3 + 受信 3
    assert sum(1 for line in lines if "→" in line) == 3                          # フロー 3 行
    assert sum(1 for line in render_screen(v2, top=8) if "→" in line) == 8


def test_anomalous_packet_line_appears_only_when_there_are_some() -> None:
    v = build_view()
    assert "異常な形のパケット" not in "\n".join(render_screen(v))
    t = v.stats.totals._replace(anomalous_packets=7)
    text = "\n".join(render_screen(replace(v, stats=replace(v.stats, totals=t))))
    assert "異常な形のパケット(切れ・不正・フラグメント): 7 件" in text
