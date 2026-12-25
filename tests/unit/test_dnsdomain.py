"""dns_domain 検知器(Step 21): ランダムさの判定の精度、DNS トンネル、DGA らしさ、正常な名前で出ないこと、状態の上限、敵対的な名前、自動対応に繋がらないこと。"""

from __future__ import annotations

import random
from dataclasses import replace

import dns_corpus as corp
import pytest
from detect_builders import NS, Sink, a, ctx

from netsentinel.core.models import Confidence, DnsEvent, Severity
from netsentinel.detect import DnsDomainConfig
from netsentinel.detect.dnsdomain import DnsDomainDetector, is_hex_blob, looks_random
from netsentinel.response.config import ResponseConfig
from netsentinel.response.decide import decide

CLIENT = "10.0.0.5"
SERVER = "198.51.100.53"
T0 = 1_700_000_000
TXT, A_REC, NULL = 16, 1, 10


def det(**over):
    sink = Sink()
    return DnsDomainDetector(DnsDomainConfig(**over), sink, ctx()), sink


def query(t: float, name: str, qtype: int = A_REC, client: str = CLIENT) -> DnsEvent:
    return DnsEvent(int((T0 + t) * NS), a(client), a(SERVER), 40000, 53, has_question=True, qname=name, qtype=qtype)


def nx(t: float, name: str, client: str = CLIENT) -> DnsEvent:
    return DnsEvent(int((T0 + t) * NS), a(SERVER), a(client), 53, 40000, is_response=True, rcode=3, has_question=True, qname=name)


def tunnel_names(n: int, domain: str = "t.example.net", seed: int = 1) -> list[str]:
    rnd = random.Random(seed)
    return [f"{corp.tunnel_subdomain(rnd)}.{domain}" for _ in range(n)]


# ---------------------------------------------------------------- ランダムさの判定
def test_looks_random_accuracy_on_normal_names_and_synthetic_dga() -> None:
    rnd = random.Random(11)
    normal = [s for s in corp.NORMAL_SLDS if len(s) >= 8] + [s for s in corp.NORMAL_SUBS if len(s) >= 8]
    assert len(corp.NORMAL_SLDS) >= 190
    assert sum(looks_random(s.lower()) for s in normal) <= len(normal) * 0.02  # 正常な名前の誤判定は 2% 以下
    n = 1000
    rates = {f.__name__: sum(looks_random(x.split(".")[0]) for x in f(rnd, n)) / n for f in (corp.dga_random_letters, corp.dga_alnum, corp.dga_hex)}
    assert rates["dga_random_letters"] >= 0.75 and rates["dga_alnum"] >= 0.90 and rates["dga_hex"] >= 0.95, rates


def test_looks_random_limits_are_explicit() -> None:
    rnd = random.Random(2)
    # 辞書の単語をつないだ DGA は見抜けない(設計上の限界。docs/detect.md に明記)
    assert sum(looks_random(x.split(".")[0]) for x in corp.dga_words(rnd, 200)) < 20
    # 短い名前・punycode・ハイフンでつないだ名前は、ランダムとしない
    assert not looks_random("xkqjzp") and not looks_random("xn--bcher-kva9c3a") and not looks_random("my-very-long-blog-post-title-2024")
    assert not looks_random("")
    assert is_hex_blob("0123456789abcdef") and not is_hex_blob("0123456789abcdeg")


# ---------------------------------------------------------------- DNS トンネル
def test_tunnel_fires_once_the_distinct_random_names_and_chars_reach_the_thresholds() -> None:
    d, sink = det(tunnel_names=50)
    names = tunnel_names(60)
    d.on_events([query(i * 0.5, n) for i, n in enumerate(names[:40])])
    assert sink.alerts == []
    d.on_events([query(20 + i * 0.5, n) for i, n in enumerate(names[40:])])
    assert len(sink.alerts) == 1
    al = sink.alerts[0]
    assert (al.detector, al.kind, al.src, al.dst, al.subject) == ("dns_domain", "dns_tunnel", CLIENT, SERVER, "example.net")
    assert al.severity == Severity.MEDIUM and "トンネル" in al.message and "確実" not in al.message
    f = al.details["features"]
    assert al.details["observed"] >= 48 and f["reason"] == "random_names" and f["random_ratio"] >= 0.9
    assert al.details["domain"] == "example.net" and 1 <= len(al.details["sample"]) <= 3 and al.confidence == Confidence.LOW


def test_the_same_names_repeated_are_not_counted_as_distinct() -> None:
    d, sink = det(tunnel_names=50)
    names = tunnel_names(10)
    d.on_events([query(i * 0.1, names[i % 10]) for i in range(500)])
    assert sink.alerts == []


def test_normal_looking_many_subdomains_do_not_fire() -> None:
    d, sink = det(tunnel_names=50)
    # 連番のホスト名(短く、ランダムでない)が、1 つのドメインの下に大量にある
    d.on_events([query(i * 0.1, f"host{i:03d}.corp.example.com") for i in range(300)])
    # 普通のサイトの、ありふれた名前を大量に
    rnd = random.Random(4)
    d.on_events([query(40 + i * 0.1, f"{rnd.choice(corp.NORMAL_SUBS)}.{rnd.choice(corp.NORMAL_SLDS)}.{rnd.choice(corp.TLDS)}") for i in range(2000)])
    assert sink.alerts == []


def test_ignore_domains_exempt_cdn_style_random_names_but_other_domains_still_fire() -> None:
    names = tunnel_names(80, domain="d1234.cloudfront.net")
    d, sink = det()
    d.on_events([query(i * 0.2, n) for i, n in enumerate(names)])
    assert sink.alerts == [] and d.ignored == 80
    d2, sink2 = det(ignore_domains=())
    d2.on_events([query(i * 0.2, n) for i, n in enumerate(names)])
    assert sink2.kinds() == ["dns_tunnel"]
    d3, sink3 = det(ignore_domains=("example.net",))  # 末尾が一致する名前だけ(ラベルの境目で)
    d3.on_events([query(i * 0.2, n) for i, n in enumerate(tunnel_names(80, domain="t.notexample.net"))])
    assert sink3.kinds() == ["dns_tunnel"]


def test_txt_null_heavy_queries_fire_with_fewer_names() -> None:
    d, sink = det(txt_names=20)
    names = tunnel_names(25, domain="c2.example.org", seed=3)
    d.on_events([query(i, n, qtype=TXT if i % 5 else NULL) for i, n in enumerate(names)])
    assert sink.kinds() == ["dns_tunnel"] and sink.alerts[0].details["features"]["reason"] == "txt_null"
    # 同じ数の TXT でも、別々のドメインへなら(SPF / DKIM の確認など)出ない
    d2, sink2 = det(txt_names=20)
    d2.on_events([query(i, f"_dmarc.site{i}.example.com".replace("example", f"example{i}"), qtype=TXT) for i in range(60)])
    assert sink2.alerts == []
    # 普通の A 記録の問い合わせが大半なら、TXT が混ざっても出ない
    d3, sink3 = det(txt_names=20)
    d3.on_events([query(i, f"www{i}.shop.example.com", qtype=TXT if i % 10 == 0 else A_REC) for i in range(100)])
    assert sink3.alerts == []


def test_window_is_tumbling_so_a_slow_trickle_does_not_fire() -> None:
    d, sink = det(tunnel_names=50, window_s=300.0)
    d.on_events([query(i * 20, n) for i, n in enumerate(tunnel_names(70))])  # 20 秒おき: 300 秒の窓に 15 件ずつ
    assert sink.alerts == []


def test_only_internal_clients_are_judged_and_clients_are_independent() -> None:
    d, sink = det(tunnel_names=50)
    names = tunnel_names(60)
    d.on_events([query(i * 0.2, n, client="203.0.113.9") for i, n in enumerate(names)])
    assert sink.alerts == []
    # 2 台が 30 件ずつ(合わせて 60 件)でも、機器ごとに数えるので、出ない
    d.on_events([query(i * 0.2, n, client=CLIENT if i % 2 else "10.0.0.6") for i, n in enumerate(names)])
    assert sink.alerts == []


def test_a_second_burst_after_an_alert_is_counted_again_from_zero() -> None:
    d, sink = det(tunnel_names=50)
    d.on_events([query(i * 0.1, n) for i, n in enumerate(tunnel_names(60, seed=1))])
    assert len(sink.alerts) == 1
    d.on_events([query(100 + i * 0.1, n) for i, n in enumerate(tunnel_names(30, seed=2))])
    assert len(sink.alerts) == 1  # 数え直しなので、30 件では出ない
    d.on_events([query(110 + i * 0.1, n) for i, n in enumerate(tunnel_names(40, seed=3))])
    assert len(sink.alerts) == 2


# ---------------------------------------------------------------- DGA らしさ
def test_dga_fires_for_distinct_random_nxdomain_domains() -> None:
    rnd = random.Random(8)
    d, sink = det(dga_names=8)
    names = corp.dga_alnum(rnd, 14)
    d.on_events([nx(i * 3, n) for i, n in enumerate(names[:6])])
    assert sink.alerts == []
    d.on_events([nx(30 + i * 3, n) for i, n in enumerate(names[6:])])
    assert sink.kinds() == ["dga_suspect"]
    al = sink.alerts[0]
    assert (al.src, al.dst, al.detector) == (CLIENT, SERVER, "dns_domain") and "DGA" in al.message and "疑い" in al.message
    assert al.details["features"]["random_ratio"] >= 0.6 and al.details["observed"] >= 8 and al.severity == Severity.MEDIUM


def test_dga_is_silent_for_typos_of_real_names_repeats_and_old_queries() -> None:
    rnd = random.Random(9)
    d, sink = det(dga_names=8)
    typos = [f"{w}x.com" for w in corp.NORMAL_SLDS[:60]]  # 存在しない普通の名前
    d.on_events([nx(i, n) for i, n in enumerate(typos)])
    assert sink.alerts == []
    d2, sink2 = det(dga_names=8)
    one = corp.dga_alnum(rnd, 1)[0]
    d2.on_events([nx(i, one) for i in range(200)])  # 同じ名前の繰り返し
    assert sink2.alerts == []
    d3, sink3 = det(dga_names=8, dga_window_s=600.0)
    d3.on_events([nx(i * 100, n) for i, n in enumerate(corp.dga_alnum(rnd, 20))])  # 100 秒おき: 窓(600 秒)に 6 件ずつ
    assert sink3.alerts == []


def test_dga_needs_most_of_the_nxdomain_names_to_look_random() -> None:
    rnd = random.Random(10)
    d, sink = det(dga_names=8, dga_ratio=0.6)
    mixed = []
    for i, n in enumerate(corp.dga_alnum(rnd, 10)):
        mixed += [n] + [f"{corp.NORMAL_SLDS[i * 3 + j]}x.com" for j in range(3)]
    d.on_events([nx(i, n) for i, n in enumerate(mixed)])  # ランダムなものは 25%
    assert sink.alerts == []


def test_dictionary_word_dga_is_a_documented_blind_spot() -> None:
    rnd = random.Random(12)
    d, sink = det(dga_names=8)
    d.on_events([nx(i, f"{rnd.choice(['table', 'garden', 'window', 'yellow'])}{rnd.choice(['family', 'bridge', 'summer', 'silver'])}{i}.com") for i in range(100)])
    assert sink.alerts == []  # 限界(docs/detect.md)。検知を主張しない


# ---------------------------------------------------------------- 状態の上限・敵対的な入力
def test_state_is_bounded_by_max_domains_and_max_clients() -> None:
    d, _ = det(max_domains=10, max_clients=5)
    rnd = random.Random(1)
    d.on_events([query(i * 0.01, f"{corp.tunnel_subdomain(rnd, 1, 20)}.dom{i}.example.com") for i in range(1000)])
    assert d.tracked() <= 10
    d.on_events([nx(i * 0.01, f"x{i}.dom{i}.example.com", client=f"10.1.{i // 250}.{i % 250 + 1}") for i in range(1000)])
    assert d.tracked() <= 10 + 5


def test_idle_state_is_dropped_by_tick() -> None:
    d, _ = det()
    d.on_events([query(0, "abc.def.example.com"), nx(0, "zzzzzzzz.example.org")])
    assert d.tracked() == 2
    d.tick(int((T0 + 5000) * NS))
    assert d.tracked() == 0


@pytest.mark.parametrize("name", ["", ".", "a", "localhost", "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + ".com", "\\x00\\x01.bad.test", "日本語.example.jp", "x" * 300 + ".com",
                                  "..", "1.2.3.4", "4.3.2.1.in-addr.arpa", "-.-.-", "ＡＢＣ.example.com"])
def test_hostile_or_odd_names_never_raise(name: str) -> None:
    d, sink = det()
    d.on_events([query(1, name), query(2, name, qtype=TXT), nx(3, name)])
    d.on_events([DnsEvent(5 * NS, a(CLIENT), a(SERVER), 1, 53), DnsEvent(6 * NS, a(CLIENT), a(SERVER), 1, 53, status=2),
                 DnsEvent(7 * NS, a(CLIENT), a(SERVER), 1, 53, status=1), DnsEvent(8 * NS, a(CLIENT), a(SERVER), 1, 53, truncated=True)])
    assert sink.alerts == [] and d.blind == 0  # 切り詰めの数は dns 検知器が数える


# ---------------------------------------------------------------- 自動対応に繋がらない・設定
def test_alerts_never_become_response_proposals() -> None:
    from netsentinel.response.config import RuleConfig

    d, sink = det(tunnel_names=50, dga_names=8)
    d.on_events([query(i * 0.1, n) for i, n in enumerate(tunnel_names(200))])
    rnd = random.Random(8)
    d.on_events([nx(300 + i, n) for i, n in enumerate(corp.dga_alnum(rnd, 40))])
    assert {"dns_tunnel", "dga_suspect"} <= set(sink.kinds())
    cfg = ResponseConfig(mode="auto", ttl_s=600, bad_ip=RuleConfig(True, 1, 0))
    for al in sink.alerts:
        assert decide(replace(al, severity=Severity.HIGH), cfg, frozenset()).skip == "no_rule"


def test_config_validation() -> None:
    for bad in (dict(window_s=0), dict(tunnel_names=0), dict(tunnel_names=501), dict(dga_ratio=0), dict(dga_ratio=1.5), dict(max_domains=0), dict(cooldown_s=-1)):
        with pytest.raises(ValueError):
            DnsDomainConfig(**bad)
    assert "in-addr.arpa" in DnsDomainConfig().ignore_domains and DnsDomainConfig().enabled
