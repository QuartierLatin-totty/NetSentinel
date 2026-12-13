"""アラート → 遮断の提案のルール(専守防衛の境界)。"""

from __future__ import annotations

import pytest
from response_helpers import DNS, GATEWAY, LOCAL, alert

from netsentinel.core.models import Severity
from netsentinel.response.config import ResponseConfig, RuleConfig
from netsentinel.response.decide import decide

LOCALS = frozenset({LOCAL, "127.0.0.1"})
CFG = ResponseConfig(mode="approve", ttl_s=600, bad_ip=RuleConfig(True, 1, 0))


def one(a, cfg=CFG):
    d = decide(a, cfg, LOCALS)
    assert not d.skip, d
    return [(p.direction, p.addr, p.ttl_s) for p in d.proposals]


def test_port_scan_against_us_blocks_ingress_from_the_source() -> None:
    assert one(alert("port_scan", "vertical", Severity.HIGH, "203.0.113.9", LOCAL)) == [("in", "203.0.113.9", 600)]


def test_port_scan_against_someone_else_is_not_ours() -> None:
    assert decide(alert("port_scan", "vertical", Severity.HIGH, "203.0.113.9", "10.0.0.77"), CFG, LOCALS).skip == "not_ours"


def test_horizontal_scan_needs_an_outside_source() -> None:
    inbound = alert("port_scan", "horizontal", Severity.HIGH, "203.0.113.9", "", details={"direction": "inbound"})
    internal = alert("port_scan", "horizontal", Severity.HIGH, "10.0.0.77", "", details={"direction": "internal"})
    assert one(inbound) == [("in", "203.0.113.9", 600)]
    assert decide(internal, CFG, LOCALS).skip == "not_ours"


def test_we_never_block_ourselves() -> None:
    assert decide(alert("port_scan", "vertical", Severity.HIGH, LOCAL, LOCAL), CFG, LOCALS).skip == "self"
    assert decide(alert("beacon", "tcp", Severity.MEDIUM, LOCAL, LOCAL), CFG, LOCALS).skip == "self"


def test_port_scan_default_needs_high_severity() -> None:
    assert decide(alert("port_scan", "vertical", Severity.MEDIUM, "203.0.113.9", LOCAL), CFG, LOCALS).skip == "below_severity"


def test_bad_ip_directions() -> None:
    d = {"listed": "198.51.100.7"}
    assert one(alert("bad_ip", "outbound", Severity.HIGH, LOCAL, "198.51.100.7", details=d)) == [("out", "198.51.100.7", 600)]
    assert one(alert("bad_ip", "inbound", Severity.LOW, "198.51.100.7", LOCAL, details=d)) == [("in", "198.51.100.7", 600)]
    assert one(alert("bad_ip", "contact", Severity.MEDIUM, "198.51.100.7", LOCAL, details=d)) == [("in", "198.51.100.7", 600), ("out", "198.51.100.7", 600)]


def test_bad_ip_between_other_hosts_is_not_ours() -> None:
    d = {"listed": "198.51.100.7"}
    assert decide(alert("bad_ip", "outbound", Severity.HIGH, "10.0.0.77", "198.51.100.7", details=d), CFG, LOCALS).skip == "not_ours"


@pytest.mark.parametrize("details", [{}, {"listed": 5}, {"listed": "nope"}, {"listed": "1.1.1.1"}])
def test_bad_ip_with_inconsistent_details_is_skipped(details) -> None:
    assert decide(alert("bad_ip", "outbound", Severity.HIGH, LOCAL, "198.51.100.7", details=details), CFG, LOCALS).skip == "bad_alert"


def test_bad_ip_listed_address_is_taken_from_details_not_trusted_blindly() -> None:
    """details の listed が、アラートの src / dst のどちらでもなければ、提案しない(取り違えで無関係なアドレスを遮断しない)。"""
    a = alert("bad_ip", "outbound", Severity.HIGH, LOCAL, "198.51.100.7", details={"listed": GATEWAY})
    assert decide(a, CFG, LOCALS).skip == "bad_alert"


def test_beacon_blocks_egress_to_the_destination_only_if_we_are_the_source() -> None:
    assert one(alert("beacon", "tcp", Severity.MEDIUM, LOCAL, "198.51.100.8")) == [("out", "198.51.100.8", 600)]
    assert decide(alert("beacon", "tcp", Severity.MEDIUM, "10.0.0.77", "198.51.100.8"), CFG, LOCALS).skip == "not_ours"


@pytest.mark.parametrize("detector", ["syn_flood", "dns", "unknown", ""])
def test_spoofable_or_unrelated_detectors_never_get_a_response(detector) -> None:
    for sev in Severity:
        assert decide(alert(detector, "x", sev, "203.0.113.9", LOCAL), ResponseConfig(mode="auto"), LOCALS).skip == "no_rule"


def test_disabled_rule_and_per_rule_ttl() -> None:
    cfg = ResponseConfig(mode="approve", ttl_s=600, port_scan=RuleConfig(False, 1, 0), beacon=RuleConfig(True, 1, 120))
    assert decide(alert("port_scan", "vertical", Severity.HIGH, "203.0.113.9", LOCAL), cfg, LOCALS).skip == "disabled"
    assert one(alert("beacon", "tcp", Severity.LOW, LOCAL, "198.51.100.8"), cfg) == [("out", "198.51.100.8", 120)]


@pytest.mark.parametrize("src,dst", [("", LOCAL), ("zzz", LOCAL), ("203.0.113.9", "zzz")])
def test_malformed_alert_addresses_are_skipped_not_crashed(src, dst) -> None:
    assert decide(alert("port_scan", "vertical", Severity.HIGH, src, dst), CFG, LOCALS).skip == "bad_alert"


def test_reason_is_bounded_and_mentions_the_detector() -> None:
    d = decide(alert("port_scan", "vertical", Severity.HIGH, "203.0.113.9", LOCAL, message="あ" * 5000), CFG, LOCALS)
    assert len(d.proposals[0].reason) <= 200 and d.proposals[0].reason.startswith("port_scan/vertical")


def test_ipv4_mapped_source_is_normalized() -> None:
    assert one(alert("port_scan", "vertical", Severity.HIGH, "::ffff:203.0.113.9", LOCAL)) == [("in", "203.0.113.9", 600)]


def test_dns_server_or_gateway_is_still_proposed_here_and_stopped_by_the_safety_check() -> None:
    """decide は「誰を遮断したいか」だけを決める。保護対象の拒否は safety の役目(manager / responder が行う)。層ごとの責任が混ざっていないことの確認。"""
    assert one(alert("port_scan", "vertical", Severity.HIGH, DNS, LOCAL)) == [("in", DNS, 600)]
