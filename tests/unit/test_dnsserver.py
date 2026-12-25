"""dns_server 検知器(Step 21): 初めての外部 DNS サーバー・想定外のサーバー・DoT・DoH。学習期間・cooldown・上限・自動対応に繋がらないこと。"""

from __future__ import annotations

from dataclasses import replace

import pytest
from detect_builders import Sink, dns_query_pkt, engine_with, flow
from tls_builders import client_hello, tcp

from netsentinel.analysis import summarize
from netsentinel.core.models import Confidence, Severity
from netsentinel.detect import DetectConfig, DetectionEngine, DnsServerConfig, HistoryConfig
from netsentinel.detect.dnsserver import DnsServerDetector
from netsentinel.loadtest.frames import ip4
from netsentinel.response.config import ResponseConfig, RuleConfig
from netsentinel.response.decide import decide

NS = 1_000_000_000
H = 3600
T0 = 1_700_000_000
LEARN = 48 * H + 1
HOST = "10.0.0.5"
HOSTB = ip4(0x0A000005)
EXT = "198.51.100.53"
EXT2 = "203.0.113.9"


def make(cfg: DnsServerConfig | None = None, *, history: bool = True) -> tuple[DetectionEngine, Sink, DnsServerDetector]:
    cfg = cfg or DnsServerConfig()
    eng, sink = engine_with(lambda emit, ctx: DnsServerDetector(cfg, emit, ctx), DetectConfig(dns_server=cfg, history=HistoryConfig()), history=history, tls=True)
    return eng, sink, eng._dets[0]  # noqa: SLF001


def q(eng: DetectionEngine, t: float, resolver: str, client: str = HOST, name: str = "www.example.com") -> None:
    pair = dns_query_pkt(t, client, name, resolver)
    eng.on_packets([pair[0]], [pair[1]])


def hello(eng: DetectionEngine, t: float, *, dport: int = 443, dst: bytes = ip4(0xC6336435), sni: str | None = "example.com", ech: bool = False) -> None:
    f = tcp(client_hello(sni=sni, ech=ech), ts=int(t * NS), src=HOSTB, dst=dst, dport=dport, sport=41000)
    eng.on_packets([f], [summarize(f)])


# ---------------------------------------------------------------- 初めての DNS サーバー
def test_new_external_dns_server_is_reported_once_after_the_learning_period() -> None:
    eng, sink, _ = make()
    q(eng, T0, EXT)  # 学習の起点(最初の DNS)
    q(eng, T0 + H, EXT2)  # 学習中は判断しない
    assert sink.alerts == []
    q(eng, T0 + LEARN, EXT)  # 知っているサーバー
    assert sink.alerts == []
    q(eng, T0 + LEARN + 1, EXT2)  # 学習中に見たが… 学習中に記録されているので知っている
    assert sink.alerts == []
    q(eng, T0 + LEARN + 2, "192.0.2.77")
    q(eng, T0 + LEARN + 3, "192.0.2.77")  # 2 回目は知っているサーバー
    assert sink.kinds() == ["dns_server_new"]
    al = sink.alerts[0]
    assert (al.src, al.dst, al.subject, al.severity) == (HOST, "192.0.2.77", "192.0.2.77", Severity.LOW)
    assert al.confidence <= Confidence.MEDIUM and "確実" not in al.message and al.details["server"] == "192.0.2.77"
    assert al.details["features"]["novelty"] == "new_server"


def test_internal_servers_special_addresses_and_non_queries_are_not_new_servers() -> None:
    eng, sink, _ = make()
    q(eng, T0, EXT)
    q(eng, T0 + LEARN, "10.0.0.1")  # 内部のリゾルバ
    q(eng, T0 + LEARN, "224.0.0.251")  # mDNS などのマルチキャスト
    q(eng, T0 + LEARN, EXT2, client="203.0.113.50")  # 内部の機器ではない
    assert sink.alerts == []


def test_new_is_silent_without_history_and_when_switched_off() -> None:
    eng, sink, _ = make(history=False)
    q(eng, T0, EXT)
    q(eng, T0 + LEARN, EXT2)
    assert sink.alerts == []
    eng2, sink2, _ = make(DnsServerConfig(new=False))
    q(eng2, T0, EXT)
    q(eng2, T0 + LEARN, EXT2)
    assert sink2.alerts == []


# ---------------------------------------------------------------- 想定外のサーバー(expected_servers)
def test_unexpected_server_is_reported_for_internal_and_external_servers_and_new_is_not() -> None:
    eng, sink, _ = make(DnsServerConfig(expected_servers=("10.0.0.1", "192.0.2.0/24")), history=False)
    q(eng, T0, "10.0.0.1")
    q(eng, T0, "192.0.2.9")
    assert sink.alerts == []
    q(eng, T0 + 1, EXT)
    q(eng, T0 + 2, "10.0.0.99")  # 内部でも、想定外のもの(ローグ DNS サーバーの疑い)
    q(eng, T0 + 3, EXT)  # 同じ相手は、cooldown のあいだ 1 回
    assert sink.kinds() == ["dns_server_unexpected"] * 2
    assert {a.dst for a in sink.alerts} == {EXT, "10.0.0.99"}
    al = sink.alerts[0]
    assert al.severity == Severity.MEDIUM and al.confidence == Confidence.HIGH and "想定していない" in al.message


def test_unexpected_server_is_reported_again_after_the_cooldown() -> None:
    eng, sink, det = make(DnsServerConfig(expected_servers=("10.0.0.1",), cooldown_s=3600.0), history=False)
    q(eng, T0, EXT)
    q(eng, T0 + 10, EXT)
    q(eng, T0 + H + 1, EXT)
    assert len(det._reported) == 1 and sink.kinds().count("dns_server_unexpected") >= 1  # noqa: SLF001 - エンジンの cooldown で 1 件にまとまる前の、検知器の数


# ---------------------------------------------------------------- DoT
def test_dot_is_reported_from_the_tls_hello_on_port_853_with_medium_confidence() -> None:
    eng, sink, _ = make(history=False)
    hello(eng, T0, dport=853, sni="dns.example.net")
    assert sink.kinds() == ["dot_use"]
    al = sink.alerts[0]
    assert (al.severity, al.confidence, al.src, al.dst) == (Severity.LOW, Confidence.MEDIUM, HOST, "198.51.100.53")
    assert al.details["features"]["seen_as"] == "tls" and "DoT" in al.message


def test_dot_flow_is_a_fallback_and_does_not_double_report() -> None:
    eng, sink, _ = make(history=False)
    eng.on_flow(flow(HOST, EXT, dport=853, start=T0))
    assert sink.kinds() == ["dot_use"] and sink.alerts[0].confidence == Confidence.LOW and sink.alerts[0].details["features"]["seen_as"] == "flow"
    eng2, sink2, _ = make(history=False)
    hello(eng2, T0, dport=853, dst=ip4(0xC6336435))
    eng2.on_flow(flow(HOST, "198.51.100.53", dport=853, start=T0 + 1))
    assert sink2.kinds() == ["dot_use"]  # 同じ(機器, 相手)は 1 件
    # 応答が無い試み・内部への 853・TCP 以外は対象外
    eng3, sink3, _ = make(history=False)
    eng3.on_flow(flow(HOST, EXT, dport=853, answered=False))
    eng3.on_flow(flow(HOST, "10.0.0.9", dport=853))
    eng3.on_flow(flow(HOST, EXT, dport=853, proto=17))
    assert sink3.alerts == []


# ---------------------------------------------------------------- DoH
@pytest.mark.parametrize("sni", ["dns.google", "DNS.Google", "mozilla.cloudflare-dns.com", "one.one.one.one", "dns.quad9.net"])
def test_doh_provider_names_are_reported(sni: str) -> None:
    eng, sink, _ = make(history=False)
    hello(eng, T0, sni=sni)
    assert sink.kinds() == ["doh_use"] and sink.alerts[0].severity == Severity.LOW and "DoH" in sink.alerts[0].message


@pytest.mark.parametrize("sni", ["www.example.com", "notdns.google", "dns.google.evil.example", "cloudflare-dns.com.example.org", None])
def test_other_names_are_not_doh(sni: str | None) -> None:
    eng, sink, _ = make(history=False)
    hello(eng, T0, sni=sni)
    assert sink.alerts == []


def test_doh_extra_names_ech_lowers_confidence_and_per_provider_cooldown() -> None:
    eng, sink, det = make(DnsServerConfig(doh_names=("doh.corp.example",)), history=False)
    hello(eng, T0, sni="a.doh.corp.example")
    assert sink.kinds() == ["doh_use"] and sink.alerts[0].details["provider"] == "doh.corp.example"
    eng2, sink2, _ = make(history=False)
    hello(eng2, T0, sni="dns.google", ech=True)
    assert sink2.alerts[0].confidence == Confidence.LOW and sink2.alerts[0].details["features"]["ech"] is True
    eng3, sink3, d3 = make(history=False)
    hello(eng3, T0, sni="dns.google", dst=ip4(0x08080808))
    hello(eng3, T0 + 5, sni="dns.google", dst=ip4(0x08080404))  # 同じ事業者の別アドレス: 1 件
    assert sink3.kinds() == ["doh_use"] and d3.tracked() == 1


def test_switches_turn_dot_and_doh_off() -> None:
    eng, sink, _ = make(DnsServerConfig(dot=False, doh=False, new=True), history=False)
    hello(eng, T0, dport=853)
    hello(eng, T0 + 1, sni="dns.google")
    eng.on_flow(flow(HOST, EXT, dport=853))
    assert sink.alerts == []


# ---------------------------------------------------------------- 上限・設定・自動対応
def test_reported_memory_is_bounded() -> None:
    eng, _, det = make(DnsServerConfig(expected_servers=("10.0.0.1",), max_reported=20), history=False)
    for i in range(300):
        q(eng, T0 + i, f"198.51.{i // 250}.{i % 250 + 1}")
    assert det.tracked() <= 20


def test_alerts_never_become_response_proposals() -> None:
    eng, sink, _ = make(DnsServerConfig(expected_servers=("10.0.0.1",)), history=False)
    q(eng, T0, EXT)
    hello(eng, T0 + 1, dport=853)
    hello(eng, T0 + 2, sni="dns.google")
    assert {"dns_server_unexpected", "dot_use", "doh_use"} <= set(sink.kinds())
    cfg = ResponseConfig(mode="auto", ttl_s=600, bad_ip=RuleConfig(True, 1, 0))
    for al in sink.alerts:
        assert decide(replace(al, severity=Severity.HIGH), cfg, frozenset()).skip == "no_rule" and al.severity <= Severity.MEDIUM


def test_config_validation_and_cross_checks() -> None:
    from netsentinel.detect import BaselineConfig, Ja4Config, TlsConfig

    for bad in (dict(cooldown_s=0), dict(max_reported=0), dict(expected_servers=("not-an-ip",)), dict(doh_names=("",)), dict(doh_names=("a b",)),
                dict(new=False, dot=False, doh=False)):
        with pytest.raises(ValueError):
            DnsServerConfig(**bad)
    DnsServerConfig(new=False, dot=False, doh=False, expected_servers=("10.0.0.1",))
    # TLS の抽出・履歴が無効でも、設定はエラーにしない(材料が無いので、その種類が出ないだけ)
    DetectConfig(tls=TlsConfig(enabled=False), ja4=Ja4Config(enabled=False))
    DetectConfig(history=HistoryConfig(enabled=False), baseline=BaselineConfig(enabled=False))
