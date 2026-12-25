"""DNS の異常の検知: NXDOMAIN の多発(DGA)、長くランダムな名前(トンネル)、問い合わせの洪水。正常な DNS では出ないことも確かめる。"""

from __future__ import annotations

import random
import string

import dns_builders as dnsb
from detect_builders import Sink, ctx, cut, dns_nx_pkt, dns_pkt, dns_query_pkt

from netsentinel.core.models import Direction, Severity
from netsentinel.detect.config import DnsAnomalyConfig
from netsentinel.detect.dns import DnsAnomalyDetector, entropy_bits, odd_reason

CLIENT = "10.0.0.5"


def det(loopback=frozenset(), **over):
    sink = Sink()
    return DnsAnomalyDetector(DnsAnomalyConfig(**over), sink, ctx(loopback)), sink


def feed(d, pairs) -> None:
    d.on_packets([f for f, _ in pairs], [s for _, s in pairs])


def rand_name(rnd: random.Random, n: int = 14, tld: str = "com") -> str:
    return "".join(rnd.choice(string.ascii_lowercase + string.digits) for _ in range(n)) + "." + tld


def tunnel_name(rnd: random.Random) -> str:
    label = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(52))  # base32 のデータ
    return f"{label}.t.example.com"


# ---------------------------------------------------------------- NXDOMAIN(DGA)
def test_dga_burst_of_distinct_nxdomain_names_fires_at_the_threshold() -> None:
    rnd = random.Random(1)
    d, sink = det(nxdomain_burst=40)
    feed(d, [dns_nx_pkt(1 + i * 0.1, CLIENT, rand_name(rnd)) for i in range(39)])
    assert sink.alerts == []
    feed(d, [dns_nx_pkt(5, CLIENT, rand_name(rnd))])
    assert len(sink.alerts) == 1
    a = sink.alerts[0]
    assert (a.detector, a.kind, a.src, a.dst, a.severity) == ("dns", "nxdomain_burst", CLIENT, "10.0.0.1", Severity.MEDIUM)
    assert a.details["count"] == 40 and a.details["distinct_names"] == 40 and "DGA" in a.message


def test_a_flood_of_nxdomain_is_high_at_three_times_the_threshold() -> None:
    rnd = random.Random(1)
    d, sink = det(nxdomain_burst=10)
    feed(d, [dns_nx_pkt(1 + i * 0.01, CLIENT, rand_name(rnd)) for i in range(35)])
    assert sink.alerts[-1].severity == Severity.HIGH and sink.alerts[0].severity == Severity.MEDIUM


def test_the_same_nxdomain_name_repeated_is_a_bug_not_dga() -> None:
    d, sink = det(nxdomain_burst=10)
    feed(d, [dns_nx_pkt(1 + i * 0.1, CLIENT, "gone.example.com") for i in range(200)])
    assert sink.alerts == []


def test_nxdomain_outside_the_window_do_not_add_up() -> None:
    rnd = random.Random(1)
    d, sink = det(nxdomain_burst=10, window_s=30)
    feed(d, [dns_nx_pkt(i * 10.0, CLIENT, rand_name(rnd)) for i in range(40)])  # 10 秒おきに 1 回
    assert sink.alerts == []


def test_nxdomain_are_counted_per_client() -> None:
    rnd = random.Random(1)
    d, sink = det(nxdomain_burst=10)
    feed(d, [dns_nx_pkt(1 + i * 0.1, f"10.0.0.{10 + i % 5}", rand_name(rnd)) for i in range(40)])  # 5 台に 8 回ずつ
    assert sink.alerts == []


def test_other_rcodes_are_not_nxdomain() -> None:
    rnd = random.Random(1)
    d, sink = det(nxdomain_burst=5)
    for rcode in (0, 2, 5):
        pairs = []
        for i in range(30):
            msg = dnsb.header(1, qr=1, rcode=rcode, qd=1) + dnsb.question(dnsb.name(rand_name(rnd)))
            pairs.append(dns_pkt(1 + i * 0.1, "10.0.0.1", CLIENT, msg, sport=53, dport=40000))
        feed(d, pairs)
    assert sink.alerts == []


# ---------------------------------------------------------------- 長くランダムな名前(トンネル)
def test_dns_tunnel_names_fire_at_the_threshold() -> None:
    rnd = random.Random(2)
    d, sink = det(odd_names=10)
    feed(d, [dns_query_pkt(1 + i * 0.5, CLIENT, tunnel_name(rnd)) for i in range(9)])
    assert sink.alerts == []
    feed(d, [dns_query_pkt(6, CLIENT, tunnel_name(rnd))])
    a = sink.alerts[0]
    assert a.kind == "odd_names" and a.details["reason"] == "random_label" and len(a.details["samples"]) == 3 and a.src == CLIENT
    assert all(len(s) <= 80 for s in a.details["samples"]) and "トンネル" in a.message


def test_very_long_name_is_odd_even_with_plain_labels() -> None:
    cfg = DnsAnomalyConfig()
    long = ".".join(["abcdefghij"] * 13) + ".com"  # 全体 > 120、各ラベルは短い
    assert odd_reason(long, cfg) == "long_name"
    assert odd_reason("www.example.com", cfg) == ""


def test_normal_names_are_never_odd() -> None:
    cfg = DnsAnomalyConfig()
    for n in ("www.google.com", "api.github.com", "cdn-1234.cloudfront.net", "d111111abcdef8.cloudfront.net", "e1234.a.akamaiedge.net",
              "ocsp.digicert.com", "time.windows.com", "_dns-sd._udp.local", "s3.dualstack.ap-northeast-1.amazonaws.com", "x" * 30 + ".example.com",
              "0123456789abcdef0123456789abcdef.example.com"):
        assert odd_reason(n, cfg) == "", n


def test_a_long_label_of_low_entropy_is_not_random() -> None:
    cfg = DnsAnomalyConfig()
    assert odd_reason("a" * 50 + ".example.com", cfg) == ""
    assert odd_reason("ab" * 25 + ".example.com", cfg) == ""
    assert odd_reason("the-quick-brown-fox-jumps-over-the-lazy-dog.example.com", cfg) == ""  # 単語をハイフンでつないだ長い名前(エントロピーは高いが、データではない)
    assert odd_reason("how-to-bake-a-chocolate-cake-with-simple-ingredients-at-home.example.com", cfg) == ""
    assert odd_reason("4f3a9c1b7e2d8a6f0b5c3e1d9a7f2b4c6e8d0a1b3c5e7f9a2b4c6d8e0f1a3b5.t.example.com", cfg) == "random_label"  # 16 進のデータ(63 文字)


def test_entropy_function_against_known_values() -> None:
    assert entropy_bits("") == 0.0 and entropy_bits("aaaa") == 0.0
    assert abs(entropy_bits("ab") - 1.0) < 1e-12 and abs(entropy_bits("abcd") - 2.0) < 1e-12
    assert abs(entropy_bits("0123456789abcdef") - 4.0) < 1e-12


def test_ignored_suffixes_are_not_judged() -> None:
    rnd = random.Random(3)
    d, sink = det(odd_names=3, ignore_suffixes=("ipfs.dweb.link",))
    feed(d, [dns_query_pkt(1 + i, CLIENT, "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(56)) + ".ipfs.dweb.link") for i in range(20)])
    assert sink.alerts == []
    d2, sink2 = det(odd_names=3, ignore_suffixes=())
    rnd = random.Random(3)
    feed(d2, [dns_query_pkt(1 + i, CLIENT, "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(56)) + ".ipfs.dweb.link") for i in range(20)])
    assert sink2.alerts  # 除外が無ければ出る(= 除外が効いている)


def test_odd_names_outside_the_window_do_not_add_up() -> None:
    rnd = random.Random(2)
    d, sink = det(odd_names=5, window_s=20)
    feed(d, [dns_query_pkt(i * 10.0, CLIENT, tunnel_name(rnd)) for i in range(30)])
    assert sink.alerts == []


# ---------------------------------------------------------------- 問い合わせの洪水
def test_query_flood_needs_a_sustained_rate() -> None:
    d, sink = det(queries_per_s=100, sustain_s=3)
    for sec in range(1, 4):
        feed(d, [dns_query_pkt(sec + i / 150, CLIENT, f"h{i}.example.com") for i in range(150)])
    assert sink.alerts == []
    feed(d, [dns_query_pkt(4.1, CLIENT, "x.example.com")])
    a = sink.alerts[0]
    assert a.kind == "query_flood" and a.details["seconds"] == 3 and a.details["queries_per_s"] == 150 and a.src == CLIENT


def test_a_short_burst_of_queries_is_fine() -> None:
    d, sink = det(queries_per_s=100, sustain_s=3)
    feed(d, [dns_query_pkt(1 + i / 500, CLIENT, f"h{i}.example.com") for i in range(500)])
    feed(d, [dns_query_pkt(9, CLIENT, "x.example.com")])
    d.close()
    assert sink.alerts == []


# ---------------------------------------------------------------- 想定外の入力・上限
def test_garbage_and_truncated_dns_never_raise_and_are_counted() -> None:
    rnd = random.Random(4)
    d, sink = det()
    pairs = [dns_pkt(1 + i, CLIENT, "10.0.0.1", bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 40)))) for i in range(300)]
    feed(d, pairs)
    assert d.undecodable > 0 and sink.alerts == []


def test_fragments_other_ports_and_non_udp_are_skipped() -> None:
    from netsentinel.core.models.packet import F_FRAGMENT, F_LATER_FRAGMENT

    d, sink = det(odd_names=1)
    rnd = random.Random(2)
    msg = dnsb.simple_query(tunnel_name(rnd))
    feed(d, [dns_pkt(1, CLIENT, "10.0.0.1", msg, pflags=F_FRAGMENT), dns_pkt(2, CLIENT, "10.0.0.1", msg, pflags=F_LATER_FRAGMENT),
             dns_pkt(3, CLIENT, "10.0.0.1", msg, sport=40000, dport=5353)])
    assert sink.alerts == [] and d.undecodable == 0
    feed(d, [dns_pkt(4, CLIENT, "10.0.0.1", msg)])
    assert len(sink.alerts) == 1


def test_loopback_duplicates_are_not_double_counted() -> None:
    rnd = random.Random(2)
    d, sink = det(loopback=frozenset({1}), odd_names=4)
    pairs = []
    for i in range(3):  # 3 回の問い合わせが、OUT と IN の 2 回ずつ見える
        n = tunnel_name(rnd)
        pairs += [dns_query_pkt(1 + i, CLIENT, n, direction=Direction.OUT, ifindex=1), dns_query_pkt(1 + i, CLIENT, n, direction=Direction.IN, ifindex=1)]
    feed(d, pairs)
    assert sink.alerts == []  # 3 回(< 4)。二重に数えると 6 回で出てしまう


def test_client_state_is_bounded() -> None:
    rnd = random.Random(2)
    d, _ = det(max_clients=100, odd_names=1000)
    feed(d, [dns_query_pkt(1 + i / 1000, f"10.1.{i // 250}.{i % 250 + 1}", tunnel_name(rnd)) for i in range(2000)])
    assert d.tracked() <= 200  # クライアント表(100)+ 1 秒の問い合わせ数(100)


def test_tick_forgets_quiet_clients() -> None:
    rnd = random.Random(2)
    d, _ = det(window_s=30, odd_names=1000)
    feed(d, [dns_query_pkt(1, f"10.0.0.{i + 1}", tunnel_name(rnd)) for i in range(20)])
    d.tick(10**9 * 10)
    assert d._clients  # noqa: SLF001
    d.tick(10**9 * 100)
    assert not d._clients  # noqa: SLF001


# ---------------------------------------------------------------- 正常な DNS
def test_a_normal_day_of_dns_raises_nothing() -> None:
    rnd = random.Random(7)
    hosts = ["www.google.com", "mail.example.org", "cdn.jsdelivr.net", "api.github.com", "ocsp.digicert.com", "time.windows.com",
             "fonts.gstatic.com", "play.google.com", "update.example.net", "connectivity-check.ubuntu.com", "d1234abcd.cloudfront.net"]
    d, sink = det()
    t = 0.0
    for _ in range(5000):
        t += rnd.random() * 2
        c = f"10.0.0.{rnd.randrange(2, 20)}"
        feed(d, [dns_query_pkt(t, c, rnd.choice(hosts))])
        if rnd.random() < 0.02:  # ときどき存在しない名前(検索ドメインの展開など)
            feed(d, [dns_nx_pkt(t + 0.01, c, rnd.choice(hosts) + ".localdomain")])
    d.close()
    assert sink.alerts == []


# ---------------------------------------------------------------- キャプチャの切り詰め(snaplen)
# 実際のキャプチャは snaplen で切れる。既定が 256 だったころ、長い名前は切れて黙って見逃された(Step 15)。
def long_tunnel_name(rnd: random.Random, n: int) -> str:
    """全体が n 文字の、63 文字以下のラベルをつないだ名前(DNS の上限は 253 文字)。"""
    labels, used = [], 0
    while used < n - 12:
        k = min(60, n - 12 - used)
        labels.append("".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(k)))
        used += k + 1
    return ".".join(labels) + ".tun.io"


def long_queries(snaplen: int, n_chars: int):
    rnd = random.Random(7)
    pairs = [dns_query_pkt(1 + i * 0.5, CLIENT, long_tunnel_name(rnd, n_chars)) for i in range(40)]
    return [cut(p, snaplen) for p in pairs]


def test_long_tunnel_names_are_detected_when_the_capture_is_long_enough() -> None:
    for n_chars in (130, 200, 220, 250):
        d, sink = det()
        feed(d, long_queries(2048, n_chars))
        assert [a.kind for a in sink.alerts][:1] == ["odd_names"], n_chars
        assert d.blind == 0


def test_names_cut_by_a_short_snaplen_are_counted_as_blind_not_silently_ignored() -> None:
    d, sink = det()
    feed(d, long_queries(256, 250))
    assert sink.alerts == []  # 名前が読めないので検知できない(これ自体は避けられない)
    assert d.blind == 40  # しかし「読めなかった」ことは数える


def test_a_name_that_fits_in_the_snaplen_is_not_blind() -> None:
    d, _sink = det()
    feed(d, [cut(p, 256) for p in [dns_query_pkt(1 + i, CLIENT, "www.example.com") for i in range(10)]])
    assert d.blind == 0


def test_cut_nxdomain_responses_are_blind_too_but_cut_answers_of_other_responses_are_not() -> None:
    d, _sink = det()
    rnd = random.Random(3)
    feed(d, [cut(dns_nx_pkt(1, CLIENT, long_tunnel_name(rnd, 250)), 80)])
    assert d.blind == 1
    ok = dnsb.header(2, qr=1, qd=1, an=1) + dnsb.question(dnsb.name("a.example.com")) + dnsb.record(dnsb.name("a.example.com"), 1, dnsb.a_rdata("192.0.2.1"))
    feed(d, [cut(dns_pkt(2, "10.0.0.1", CLIENT, ok, sport=53, dport=40000), 14 + 20 + 8 + 12 + 20)])  # 問い合わせ名は読める。答えだけ切れた
    assert d.blind == 1
