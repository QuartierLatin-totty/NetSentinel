"""bad_name 検知器(Step 21): 一覧の読み込み(形式・安全性・上限)、照合(完全一致・サブドメイン・境目)、DNS と SNI、cooldown、自動対応に繋がらないこと。"""

from __future__ import annotations

import os
from dataclasses import replace

import pytest
from detect_builders import Sink, dns_query_pkt, engine_with
from tls_builders import client_hello, tcp

from netsentinel.analysis import summarize
from netsentinel.core.errors import ConfigError
from netsentinel.core.models import Confidence, Severity
from netsentinel.detect import BadNameConfig, DetectConfig, DetectionEngine
from netsentinel.detect.badname import BadNameDetector, load_name_list
from netsentinel.loadtest.frames import ip4
from netsentinel.response.config import ResponseConfig, RuleConfig
from netsentinel.response.decide import decide

NS = 1_000_000_000
T0 = 1_700_000_000
HOST = "10.0.0.5"
BIG = 1 << 20


def load(tmp_path, text: str, **kw):
    f = tmp_path / "names.txt"
    f.write_text(text)
    return load_name_list(str(f), max_entries=kw.pop("max_entries", 1000), max_bytes=kw.pop("max_bytes", BIG))


def make(names=("evil.test", "bad.example.org"), **cfg_kw) -> tuple[DetectionEngine, Sink, BadNameDetector]:
    cfg = BadNameConfig(**cfg_kw)
    eng, sink = engine_with(lambda emit, ctx: BadNameDetector(cfg, emit, ctx, names=frozenset(names)), DetectConfig(bad_name=cfg), tls=True)
    return eng, sink, eng._dets[0]  # noqa: SLF001


def q(eng, t: float, name: str, client: str = HOST) -> None:
    pair = dns_query_pkt(t, client, name, "10.0.0.1")
    eng.on_packets([pair[0]], [pair[1]])


def hello(eng, t: float, sni: str | None, *, src: bytes = ip4(0x0A000005), ech: bool = False) -> None:
    f = tcp(client_hello(sni=sni, ech=ech), ts=int(t * NS), src=src, dst=ip4(0xC6336435), dport=443, sport=41000)
    eng.on_packets([f], [summarize(f)])


# ---------------------------------------------------------------- 一覧の読み込み
def test_list_formats_hosts_wildcards_comments_case_and_trailing_dots(tmp_path) -> None:
    names, skipped = load(tmp_path, """# comment
Evil.Test
0.0.0.0 hosts.example   # hosts 形式
127.0.0.1\tlocal.example
*.wild.example
.dot.example
trail.example.
; semicolon
com
not a domain!!
192.168.0.1
""")
    assert names == {"evil.test", "hosts.example", "local.example", "wild.example", "dot.example", "trail.example"}
    assert skipped == 3  # "com"(1 ラベル: すべてに一致させない)・名前でないもの・IP アドレス


def test_garbage_only_file_is_an_error_but_comment_only_is_fine(tmp_path) -> None:
    assert load(tmp_path, "# nothing\n\n") == (frozenset(), 0)
    with pytest.raises(ConfigError, match="読める行がありません"):
        load(tmp_path, "<html>403 Forbidden</html>\n")


def test_file_safety_and_size_and_entry_limits(tmp_path) -> None:
    f = tmp_path / "n.txt"
    f.write_text("evil.test\n")
    assert load_name_list(str(f), max_entries=10, max_bytes=BIG)[0] == {"evil.test"}
    with pytest.raises(ConfigError, match="開けません"):
        load_name_list(str(tmp_path / "missing"), max_entries=10, max_bytes=BIG)
    link = tmp_path / "link.txt"
    link.symlink_to(f)
    with pytest.raises(ConfigError, match="開けません"):
        load_name_list(str(link), max_entries=10, max_bytes=BIG)
    os.mkfifo(tmp_path / "fifo")
    with pytest.raises(ConfigError, match="通常のファイル"):
        load_name_list(str(tmp_path / "fifo"), max_entries=10, max_bytes=BIG)
    f.chmod(0o666)
    with pytest.raises(ConfigError, match="書き換え"):
        load_name_list(str(f), max_entries=10, max_bytes=BIG)
    f.chmod(0o644)
    with pytest.raises(ConfigError, match="大きすぎ"):
        load_name_list(str(f), max_entries=10, max_bytes=5)
    f.write_text("\n".join(f"d{i}.example" for i in range(50)))
    with pytest.raises(ConfigError, match="多すぎ"):
        load_name_list(str(f), max_entries=10, max_bytes=BIG)


def test_detector_reads_all_files_and_enforces_the_total_limit(tmp_path) -> None:
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("one.example\ntwo.example\n")
    b.write_text("three.example\nfour.example\n")
    sink = Sink()
    from detect_builders import ctx

    d = BadNameDetector(BadNameConfig(files=(str(a), str(b))), sink, ctx())
    assert d.names == {"one.example", "two.example", "three.example", "four.example"}
    with pytest.raises(ConfigError, match="多すぎ"):
        BadNameDetector(BadNameConfig(files=(str(a), str(b)), max_entries=3), sink, ctx())


# ---------------------------------------------------------------- 照合
@pytest.mark.parametrize("qname,listed", [("evil.test", "evil.test"), ("EVIL.Test.", "evil.test"), ("a.b.evil.test", "evil.test"), ("x.bad.example.org", "bad.example.org"),
                                          ("bad.example.org", "bad.example.org")])
def test_dns_query_matches_exact_names_and_subdomains(qname: str, listed: str) -> None:
    eng, sink, _ = make()
    q(eng, T0, qname)
    assert sink.kinds() == ["bad_domain_query"]
    al = sink.alerts[0]
    assert (al.src, al.dst, al.subject, al.severity, al.confidence) == (HOST, "10.0.0.1", listed, Severity.MEDIUM, Confidence.HIGH)
    assert al.details["listed"] == listed and "問い合わせただけ" in al.message


@pytest.mark.parametrize("qname", ["notevil.test", "evil.test.example.com", "test", "example.org", "good.example.org", "evil.tes", "", "a.b"])
def test_non_matching_names_are_silent(qname: str) -> None:
    eng, sink, _ = make()
    q(eng, T0, qname)
    assert sink.alerts == []


def test_the_longest_listed_name_is_reported_and_parent_only_does_not_match_a_sibling() -> None:
    eng, sink, det = make(names=("evil.test", "c2.evil.test"))
    assert det.match("x.c2.evil.test") == "c2.evil.test" and det.match("x.evil.test") == "evil.test" and det.match("c2.evil.testx") == ""
    q(eng, T0, "x.c2.evil.test")
    assert sink.alerts[0].subject == "c2.evil.test"


def test_only_internal_hosts_queries_count_and_responses_do_not() -> None:
    eng, sink, _ = make()
    q(eng, T0, "evil.test", client="203.0.113.50")
    from detect_builders import dns_nx_pkt

    pair = dns_nx_pkt(T0, HOST, "evil.test", "10.0.0.1")
    eng.on_packets([pair[0]], [pair[1]])  # 応答(NXDOMAIN)だけでは出さない
    assert sink.alerts == []


def test_same_host_and_name_is_reported_once_per_cooldown_but_other_hosts_and_names_are_separate() -> None:
    eng, sink, det = make(cooldown_s=600.0)
    for i in range(50):
        q(eng, T0 + i, f"x{i}.evil.test")
    assert sink.kinds() == ["bad_domain_query"]  # 配下の別の名前でも、同じ一覧の名前なら 1 件
    q(eng, T0 + 5, "evil.test", client="10.0.0.6")
    q(eng, T0 + 6, "bad.example.org")
    assert len(sink.alerts) == 3
    q(eng, T0 + 700, "evil.test")
    assert len(sink.alerts) == 4 and det.hits == 4


def test_sni_match_is_high_and_ech_lowers_it() -> None:
    eng, sink, _ = make()
    hello(eng, T0, "Api.Evil.Test")
    assert sink.kinds() == ["bad_sni"]
    al = sink.alerts[0]
    assert (al.severity, al.confidence, al.subject, al.dst) == (Severity.HIGH, Confidence.HIGH, "evil.test", "198.51.100.53")
    eng2, sink2, _ = make()
    hello(eng2, T0, "evil.test", ech=True)
    assert (sink2.alerts[0].severity, sink2.alerts[0].confidence) == (Severity.MEDIUM, Confidence.LOW) and "ECH" in sink2.alerts[0].message
    eng3, sink3, _ = make()
    hello(eng3, T0, None)
    hello(eng3, T0, "good.example.com")
    hello(eng3, T0, "evil.test", src=ip4(0xCB007132))  # 内部の機器ではない
    assert sink3.alerts == []


def test_switches_and_bounded_memory() -> None:
    eng, sink, _ = make(dns=False)
    q(eng, T0, "evil.test")
    assert sink.alerts == []
    hello(eng, T0, "evil.test")
    assert sink.kinds() == ["bad_sni"]
    eng2, sink2, _ = make(sni=False)
    hello(eng2, T0, "evil.test")
    assert sink2.alerts == []
    names = tuple(f"d{i}.evil.test" for i in range(200))
    eng3, _, det = make(names=names, max_reported=20)
    for i, n in enumerate(names):
        q(eng3, T0 + i, n)
    assert det.tracked() <= 20


def test_alerts_never_become_response_proposals() -> None:
    eng, sink, _ = make()
    q(eng, T0, "evil.test")
    hello(eng, T0, "evil.test")
    assert set(sink.kinds()) == {"bad_domain_query", "bad_sni"}
    cfg = ResponseConfig(mode="auto", ttl_s=600, bad_ip=RuleConfig(True, 1, 0))
    for al in sink.alerts:
        assert decide(replace(al, severity=Severity.HIGH), cfg, frozenset()).skip == "no_rule"


def test_config_validation_and_empty_files_means_no_detector() -> None:
    for bad in (dict(cooldown_s=0), dict(max_entries=0), dict(max_file_bytes=0), dict(max_reported=0), dict(files=("",)), dict(files=("/x",), dns=False, sni=False)):
        with pytest.raises(ValueError):
            BadNameConfig(**bad)
    from detect_builders import Sink as S
    from netsentinel.detect.engine import build_detectors
    from detect_builders import ctx

    assert not [d for d in build_detectors(DetectConfig(), S(), ctx()) if d.name == "bad_name"]
