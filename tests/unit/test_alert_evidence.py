"""アラートの共通の形(Step 16): 確信度・対象(subject)・根拠の標準項目。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from detect_traffic import full_day

from netsentinel.cli.detect import replay
from netsentinel.core.models import Alert, Confidence, Severity, evidence
from netsentinel.detect import DetectConfig, DetectionEngine
from netsentinel.detect.base import confidence_for
from netsentinel.pcap import PcapNgWriter


def test_confidence_is_how_far_the_threshold_was_exceeded_and_is_not_the_severity() -> None:
    assert confidence_for(15, 15) == Confidence.LOW
    assert confidence_for(29, 15) == Confidence.LOW
    assert confidence_for(30, 15) == Confidence.MEDIUM
    assert confidence_for(59, 15) == Confidence.MEDIUM
    assert confidence_for(60, 15) == Confidence.HIGH
    assert confidence_for(5, 0) == Confidence.MEDIUM  # しきい値 0 は比にならない(落ちない)
    assert Confidence is not Severity and Confidence.HIGH == 3 and Severity.HIGH == 3  # 別の型。値が同じでも取り違えない


def test_evidence_omits_missing_values_and_keeps_extras() -> None:
    assert evidence() == {}
    e = evidence(observed=40, threshold=15, unit="回", window_s=60, features={"a": 1}, sample=["x"], reason="long")
    assert e == {"observed": 40, "threshold": 15, "unit": "回", "window_s": 60, "features": {"a": 1}, "sample": ["x"], "reason": "long"}
    assert evidence(observed=0)["observed"] == 0  # 0 は「無い」ではない


def test_alert_key_includes_the_subject_and_to_dict_carries_confidence() -> None:
    a = Alert(1, "d", "k", Severity.LOW, "10.0.0.1", "", "m", subject="a.example")
    b = Alert(1, "d", "k", Severity.LOW, "10.0.0.1", "", "m", subject="b.example")
    assert a.key != b.key and a.key[-1] == "a.example"
    d = a.to_dict()
    assert d["confidence"] == 2 and d["confidence_name"] == "MEDIUM" and d["subject"] == "a.example" and d["severity_name"] == "LOW"
    json.dumps(d)


def test_the_engine_suppresses_duplicates_per_subject_not_across_subjects() -> None:
    got: list[Alert] = []
    eng = DetectionEngine(DetectConfig(), on_alert=[got.append], detectors=[])
    for subject in ("a.example", "a.example", "b.example"):
        eng._emit(Alert(10**9, "x", "k", Severity.LOW, "10.0.0.1", "", "m", subject=subject))
    assert [a.subject for a in got] == ["a.example", "b.example"]  # 同じ対象の 2 回目だけ抑制される


@pytest.fixture(scope="module")
def attack_alerts(tmp_path_factory):
    d = tmp_path_factory.mktemp("ev")
    pcap = d / "attack.pcapng"
    with PcapNgWriter(pcap) as w:
        for f in full_day(attacks=True):
            w.write(f)
    bl = d / "bad.txt"
    bl.write_text("203.0.113.250\n")
    bl.chmod(0o644)
    cfg = d / "c.toml"
    cfg.write_text(f'[logging]\nlevel = "ERROR"\n[detect.bad_ip]\nfiles = ["{bl}"]\n')
    alerts, _ = replay(pcap, cfg, {})
    return alerts


def test_every_alert_from_the_known_attacks_explains_itself_in_the_standard_form(attack_alerts) -> None:
    assert {(a.detector, a.kind) for a in attack_alerts} >= {("port_scan", "vertical"), ("syn_flood", "distributed"), ("dns", "odd_names"),
                                                              ("dns", "nxdomain_burst"), ("beacon", "tcp"), ("bad_ip", "outbound")}
    for a in attack_alerts:
        d = a.details
        assert isinstance(a.confidence, Confidence)
        json.dumps(d)  # JSON にできる
        if a.detector != "bad_ip":  # しきい値のある検知は、実測値としきい値と単位がそろっている
            assert {"observed", "threshold", "unit"} <= set(d), (a.detector, a.kind, d)
            assert d["observed"] >= d["threshold"] or a.detector == "beacon"
        assert "features" in d, (a.detector, a.kind)


def test_confidence_tracks_how_far_over_the_threshold_each_alert_was(attack_alerts) -> None:
    for a in attack_alerts:
        d = a.details
        if a.detector in ("port_scan", "dns", "syn_flood") and d.get("threshold"):
            assert a.confidence == confidence_for(d["observed"], d["threshold"]), (a.detector, a.kind)
    bad = next(a for a in attack_alerts if a.detector == "bad_ip")
    assert bad.confidence == Confidence.HIGH  # 一覧に完全に一致し、接続の向きも見えた
    assert any(a.confidence != Confidence(int(a.severity)) for a in attack_alerts)  # 重大度と確信度は同じにならない


def test_old_detail_keys_are_still_there_for_existing_consumers(attack_alerts) -> None:
    scan = next(a for a in attack_alerts if a.detector == "port_scan")
    assert {"ports", "sample_ports", "window_s", "threshold", "direction"} <= set(scan.details)
    odd = next(a for a in attack_alerts if a.kind == "odd_names")
    assert {"count", "samples", "reason"} <= set(odd.details) and odd.details["sample"] == odd.details["samples"]
