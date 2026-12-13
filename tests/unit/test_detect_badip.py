"""悪性 IP: 一覧ファイルの読み込み(形式・安全性)と、パケットとの照合。"""

from __future__ import annotations

import os

import pytest
from detect_builders import ACK, SYN, Sink, ctx, pkt, syn

from netsentinel.core.errors import ConfigError
from netsentinel.core.models import Direction, Severity
from netsentinel.detect.badip import BadIpDetector
from netsentinel.detect.config import BadIpConfig
from netsentinel.detect.iplist import MAX_BYTES, load_ip_list, parse_lines
from netsentinel.detect.netset import IpSet, ip_text, parse_set

BAD = "203.0.113.66"
HOME = "10.0.0.5"


def ipset(*items: str) -> IpSet:
    return parse_set(list(items))


def det(*items: str, loopback=frozenset(), **over):
    sink = Sink()
    return BadIpDetector(BadIpConfig(**over), sink, ctx(loopback), bad=ipset(*items or (BAD,))), sink


def feed(d, summaries) -> None:
    d.on_packets([None] * len(summaries), summaries)


# ---------------------------------------------------------------- 一覧の読み込み
def test_parse_lines_accepts_common_blocklist_formats() -> None:
    s = IpSet()
    st = parse_lines("""
# コメント
; これもコメント
192.0.2.1
192.0.2.2   # 末尾のコメント
198.51.100.0/24 ; SBL12345
203.0.113.5,malware,2024-01-01
2001:db8::/32
   10.9.8.7\t
garbage line
999.1.1.1
""", s)
    assert (st.entries, st.skipped) == (6, 2) and st.examples == ("garbage line", "999.1.1.1")
    for ok in ("192.0.2.1", "192.0.2.2", "198.51.100.200", "203.0.113.5", "2001:db8::1", "10.9.8.7"):
        assert ip_text(b"") == "" and __import__("ipaddress").ip_address(ok).packed in s


def test_comment_only_and_empty_files_are_fine_but_all_garbage_is_a_format_error(tmp_path) -> None:
    f = tmp_path / "l.txt"
    f.write_text("# nothing\n\n")
    assert load_ip_list(str(f), IpSet()).entries == 0
    f.write_text("<html>403 Forbidden</html>\nnot a list\n")  # ダウンロードに失敗して、エラーページを保存したときなど
    with pytest.raises(ConfigError, match="読める行がありません"):
        load_ip_list(str(f), IpSet())


def test_file_safety_checks(tmp_path) -> None:
    f = tmp_path / "l.txt"
    f.write_text("192.0.2.1\n")
    assert load_ip_list(str(f), IpSet()).entries == 1
    with pytest.raises(ConfigError, match="開けません"):
        load_ip_list(str(tmp_path / "missing.txt"), IpSet())
    with pytest.raises(ConfigError):
        load_ip_list(str(tmp_path), IpSet())  # ディレクトリ
    link = tmp_path / "link.txt"
    link.symlink_to(f)
    with pytest.raises(ConfigError, match="開けません"):
        load_ip_list(str(link), IpSet())  # シンボリックリンクは追わない
    f.chmod(0o666)
    with pytest.raises(ConfigError, match="書き換え"):
        load_ip_list(str(f), IpSet())
    f.chmod(0o644)
    big = tmp_path / "big.txt"
    with open(big, "wb") as fh:
        fh.truncate(MAX_BYTES + 1)
    with pytest.raises(ConfigError, match="大きすぎ"):
        load_ip_list(str(big), IpSet())
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(ConfigError, match="通常のファイル"):
        load_ip_list(str(fifo), IpSet())


def test_entry_limit_is_a_config_error(tmp_path) -> None:
    f = tmp_path / "l.txt"
    f.write_text("\n".join(f"192.0.2.{i}" for i in range(50)))
    with pytest.raises(ConfigError, match="多すぎ"):
        load_ip_list(str(f), IpSet(max_entries=10))


def test_detector_loads_files_from_the_config_and_reports_the_problem_in_config_terms(tmp_path) -> None:
    good = tmp_path / "a.txt"
    good.write_text("203.0.113.66\n198.51.100.0/24\n")
    other = tmp_path / "b.txt"
    other.write_text("2001:db8::bad\n")
    d = BadIpDetector(BadIpConfig(files=(str(good), str(other))), Sink(), ctx())
    assert len(d.bad) == 3
    with pytest.raises(ConfigError, match=r"\[detect.bad_ip\]"):
        BadIpDetector(BadIpConfig(files=(str(tmp_path / "nope.txt"),)), Sink(), ctx())


# ---------------------------------------------------------------- 照合
def test_outbound_connection_to_a_listed_address_is_high() -> None:
    d, sink = det()
    feed(d, [syn(5, HOME, BAD, dport=8080), pkt(5.01, BAD, 8080, HOME, 40000, flags=SYN | ACK)])
    a = sink.alerts[0]
    assert (a.detector, a.kind, a.severity, a.src, a.dst) == ("bad_ip", "outbound", Severity.HIGH, HOME, BAD)
    assert a.details["listed"] == BAD and a.details["dport"] == 8080 and a.details["list_size"] == 1 and "8080" in a.message


def test_inbound_connection_from_a_listed_address_is_low() -> None:
    d, sink = det()
    feed(d, [syn(5, BAD, HOME, dport=22)])
    a = sink.alerts[0]
    assert (a.kind, a.severity, a.src, a.dst) == ("inbound", Severity.LOW, BAD, HOME)


def test_a_conversation_seen_from_the_middle_has_an_unknown_direction() -> None:
    d, sink = det()
    feed(d, [pkt(5, HOME, 40000, BAD, 443, flags=ACK, payload=100)])
    a = sink.alerts[0]
    assert (a.kind, a.severity) == ("contact", Severity.MEDIUM) and "不明" in a.message


def test_direction_is_decided_by_the_syn_not_by_who_appears_first() -> None:
    d, sink = det()
    feed(d, [pkt(5, BAD, 443, HOME, 40000, flags=ACK, payload=50), syn(5.1, HOME, BAD, dport=443)])  # 先に応答側のパケット、後で SYN
    assert sink.alerts[0].kind == "outbound"


def test_listed_cidr_and_ipv6_match() -> None:
    d, sink = det("198.51.100.0/24", "2001:db8:bad::/48")
    feed(d, [syn(1, HOME, "198.51.100.200"), syn(2, "2001:db8::5", "2001:db8:bad::77")])
    assert sorted(a.dst for a in sink.alerts) == ["198.51.100.200", "2001:db8:bad::77"]


def test_unlisted_traffic_makes_no_alert() -> None:
    d, sink = det()
    feed(d, [syn(i * 0.01, HOME, f"198.51.100.{i % 200 + 1}") for i in range(500)])
    assert sink.alerts == [] and d.hits == 0


def test_the_same_address_is_reported_at_most_once_a_minute_by_the_detector() -> None:
    d, sink = det()
    for i in range(50):
        feed(d, [syn(i, HOME, BAD, sport=40000 + i)])  # 50 秒間、毎秒接続
    assert len(sink.alerts) == 1
    feed(d, [syn(61, HOME, BAD, sport=50000)])
    assert len(sink.alerts) == 2


def test_two_listed_addresses_in_one_batch_are_both_reported() -> None:
    d, sink = det(BAD, "203.0.113.67")
    feed(d, [syn(1, HOME, BAD), syn(1, HOME, "203.0.113.67"), syn(1, HOME, "198.51.100.1")])
    assert sorted(a.dst for a in sink.alerts) == [BAD, "203.0.113.67"]


def test_loopback_duplicates_are_skipped_when_configured() -> None:
    d, sink = det("127.0.0.9", loopback=frozenset({1}))
    feed(d, [syn(1, "127.0.0.1", "127.0.0.9", direction=Direction.IN, ifindex=1)])
    assert sink.alerts == []
    feed(d, [syn(2, "127.0.0.1", "127.0.0.9", direction=Direction.OUT, ifindex=1)])
    assert len(sink.alerts) == 1


def test_non_ip_and_empty_batches_are_safe() -> None:
    from netsentinel.core.models import PacketSummary

    d, sink = det("0.0.0.0/0")
    d.on_packets([], [])
    s = PacketSummary(1, Direction.OUT, 1, 60, 60)  # アドレスの無いフレーム(src / dst が空)
    feed(d, [s])
    assert sink.alerts == []


def test_the_reported_table_is_bounded() -> None:
    import netsentinel.detect.badip as mod

    d, _ = det("0.0.0.0/1", "128.0.0.0/1")
    old = mod._MAX_REPORTED  # noqa: SLF001
    mod._MAX_REPORTED = 50  # noqa: SLF001
    try:
        for i in range(400):
            feed(d, [syn(i * 100.0, HOME, f"{1 + i // 250}.{i % 250}.0.1")])
    finally:
        mod._MAX_REPORTED = old  # noqa: SLF001
    assert d.tracked() <= 50
