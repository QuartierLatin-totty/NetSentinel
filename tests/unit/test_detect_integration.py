"""検知の統合テスト: 実際のフレーム → 本物のパーサ・フロー表・統計・検知(Monitor)。
合成した攻撃は全部見つかり、ふつうの通信だけなら 1 件も出ない(誤検知なし)ことを確かめる。"""

from __future__ import annotations

import pytest
from detect_traffic import full_day

from netsentinel.core.models import Alert, Severity
from netsentinel.detect import BadIpConfig, DetectConfig
from netsentinel.loadtest.bench import GeneratedSource
from netsentinel.pipeline import Pipeline
from netsentinel.service.monitor import Monitor


def run(frames, cfg: DetectConfig | None = None, **kw) -> tuple[list[Alert], Monitor]:
    alerts: list[Alert] = []
    m = Monitor("synthetic", wall_clock=False, detect_config=cfg or DetectConfig(), on_alert=[alerts.append], **kw)
    p = Pipeline(GeneratedSource(iter(frames)), [m.make_sink()], overflow="block")
    m.pipeline = p
    p.run()
    m.finish()
    return alerts, m


@pytest.fixture(scope="module")
def blocklist(tmp_path_factory):
    f = tmp_path_factory.mktemp("bl") / "bad.txt"
    f.write_text("# test list\n203.0.113.250\n192.0.2.0/24 ; documentation range\n")
    return f


@pytest.fixture(scope="module")
def attacked(blocklist):
    cfg = DetectConfig(bad_ip=BadIpConfig(files=(str(blocklist),)))
    return run(full_day(attacks=True), cfg)


def by(alerts, detector, kind=None):
    return [a for a in alerts if a.detector == detector and (kind is None or a.kind == kind)]


def test_normal_traffic_alone_raises_no_alert(blocklist) -> None:
    cfg = DetectConfig(bad_ip=BadIpConfig(files=(str(blocklist),)))
    for seed in (1, 2, 3):
        alerts, m = run(full_day(attacks=False, seed=seed), cfg)
        assert alerts == [], [(a.detector, a.kind, a.message) for a in alerts]
        s = m.detect.stats()
        assert s.errors == 0 and s.disabled == ()
        assert m.view().stats.totals.packets > 15_000  # 本当に流した(空振りではない)


def test_every_synthetic_attack_is_found_once_per_severity(attacked) -> None:
    """同じ件は 1 件だけ。ただし激しくなったとき(重大度が上がったとき)だけ、もう一度出る。"""
    alerts, _ = attacked
    per_key: dict[tuple, list[int]] = {}
    for a in alerts:  # 出た順(ts_ns はその通信の時刻で、フローが期限切れで届く順とは前後しうる)
        per_key.setdefault((a.detector, a.kind, a.src, a.dst), []).append(int(a.severity))
    for key, sev in per_key.items():
        assert sev == sorted(set(sev)), (key, sev)  # 同じ重大度の再通知なし・下がらない
    assert len(alerts) == 9 and {k for k, v in per_key.items() if len(v) == 2} == {
        ("port_scan", "vertical", "203.0.113.9", "10.0.0.2"),
        ("dns", "odd_names", "10.0.0.16", "10.0.0.1"),
    }
    found = sorted(per_key)
    assert found == sorted([
        ("port_scan", "vertical", "203.0.113.9", "10.0.0.2"),
        ("syn_flood", "distributed", "", "10.0.0.3"),
        ("dns", "nxdomain_burst", "10.0.0.15", "10.0.0.1"),
        ("dns", "odd_names", "10.0.0.16", "10.0.0.1"),
        ("dns_domain", "dga_suspect", "10.0.0.15", "10.0.0.1"),  # Step 21: 同じ DGA を、ランダムなドメインの数でも見つける
        ("beacon", "tcp", "10.0.0.17", "198.51.100.200"),
        ("bad_ip", "outbound", "10.0.0.18", "203.0.113.250"),
    ]), found


def test_alert_contents_explain_the_reason(attacked) -> None:
    alerts, _ = attacked
    scan = by(alerts, "port_scan")[0]
    assert scan.details["ports"] >= 15 and scan.details["direction"] == "inbound" and scan.severity >= Severity.MEDIUM
    flood = by(alerts, "syn_flood")[0]
    assert flood.severity == Severity.HIGH and flood.details["syn_per_s"] >= 500 and flood.details["response_ratio"] == 0.0
    beacon = by(alerts, "beacon")[0]
    assert beacon.details["port"] == 8443 and 55 <= beacon.details["median_interval_s"] <= 65 and beacon.details["jitter"] <= 0.15
    assert by(alerts, "bad_ip")[0].severity == Severity.HIGH
    for a in alerts:
        json_ok = a.to_dict()
        assert json_ok["severity_name"] in ("LOW", "MEDIUM", "HIGH") and a.message and a.ts_ns > 0


def test_alert_times_follow_the_traffic_not_the_wall_clock(attacked) -> None:
    from detect_traffic import T0

    alerts, _ = attacked
    t = {a.detector + "/" + a.kind: (a.ts_ns / 1e9 - T0) for a in alerts}
    assert 300 <= t["port_scan/vertical"] <= 340  # スキャンは 300 秒から。探りが終わって(無応答のものは 30 秒後に)フローとして届く
    assert 400 <= t["syn_flood/distributed"] <= 412
    assert 500 <= t["dns/nxdomain_burst"] <= 560
    assert 600 <= t["dns/odd_names"] <= 640
    assert 100 + 9 * 60 <= t["beacon/tcp"] <= 100 + 9 * 60 + 60  # 10 回目の接続のあと
    assert 800 <= t["bad_ip/outbound"] <= 801


def test_allowlist_silences_exactly_the_listed_parties(blocklist) -> None:
    cfg = DetectConfig(bad_ip=BadIpConfig(files=(str(blocklist),)), allowlist=("203.0.113.9", "10.0.0.17"))
    alerts, m = run(full_day(attacks=True), cfg)
    assert {a.detector for a in alerts} == {"syn_flood", "dns", "dns_domain", "bad_ip"}
    assert m.detect.stats().suppressed_allowlist >= 2


def test_disabling_a_detector_removes_only_that_detector(blocklist) -> None:
    from netsentinel.detect import PortScanConfig

    cfg = DetectConfig(bad_ip=BadIpConfig(files=(str(blocklist),)), port_scan=PortScanConfig(enabled=False))
    alerts, m = run(full_day(attacks=True), cfg)
    assert "port_scan" not in {a.detector for a in alerts} and len(alerts) == 7
    assert "port_scan" not in m.detect.stats().detectors


def test_detection_off_means_no_engine_and_no_cost() -> None:
    alerts, m = run(full_day(attacks=True), DetectConfig(enabled=False))
    assert alerts == [] and m.detect is None
    v = m.view()
    assert v.detect is None and v.recent_alerts == ()


def test_view_and_snapshot_carry_the_alerts(attacked) -> None:
    from netsentinel.service.snapshot import view_to_dict

    _, m = attacked
    v = m.view(finished=True)
    assert v.detect.alerts == 9 and len(v.recent_alerts) == 9 and v.recent_alerts[0].ts_ns >= v.recent_alerts[-1].ts_ns  # 新しい順
    d = view_to_dict(v)["alerts"]
    assert d["enabled"] and d["alerts"] == 9 and len(d["recent"]) == 9 and d["by_detector"]["dns"] == 3 and d["errors"] == 0
    import json

    json.dumps(d)


def test_a_disabled_detector_shows_up_in_the_health_report() -> None:
    alerts, m = run(full_day(attacks=False)[:2000])
    assert m.view().health.level.name == "OK"
    det = m.detect._dets[0]  # noqa: SLF001

    def boom(*_a):
        raise RuntimeError("x")

    det.on_flow = boom
    m.detect._flow = [det]  # noqa: SLF001
    for i in range(10):
        m.detect.on_flow(None)
    v = m.view()
    assert "port_scan" in m.detect.stats().disabled  # (None を渡すので、履歴への入力 "history" も一緒に止まる)
    assert any(i.code == "disabled" for i in v.health.issues) and v.health.level.name != "OK"


def test_the_last_flows_closed_at_shutdown_are_still_examined() -> None:
    """入力が尽きて、フロー表を閉じるときに出力されるフロー(SHUTDOWN)も、検知に渡る(finish で engine を最後に閉じる)。"""
    from detect_traffic import Day

    day = Day(2)
    day.port_scan(10, ports=40, rate=100)  # 0.4 秒で終わる: 無応答のフローはまだ期限切れになっていない
    alerts, _ = run(day.frames())
    assert [a.detector for a in alerts] == ["port_scan"]


def test_monitor_with_the_engine_matches_a_monitor_without_it_on_everything_else() -> None:
    """検知を足しても、統計・フロー・健全性の数字は変わらない(検知は読み取り専用)。"""
    frames = full_day(attacks=True)[:15000]
    _, a = run(frames, DetectConfig(enabled=False))
    _, b = run(frames, DetectConfig())
    va, vb = a.view(finished=True), b.view(finished=True)
    assert va.stats.totals == vb.stats.totals and va.flow_stats == vb.flow_stats
    assert va.health.level == vb.health.level and va.analysis.packets == vb.analysis.packets


def test_truncated_dns_names_reach_the_engine_stats_and_the_monitor_health() -> None:
    """snaplen 256 で切れた長い名前は、エンジンの統計 → 健全性の警告まで届く(検知が漏れていることを利用者が知れる)。"""
    import random

    from detect_builders import cut, dns_query_pkt

    from netsentinel.core.models import HealthLevel
    from netsentinel.detect import DetectConfig, DetectionEngine
    from netsentinel.stats import HealthMonitor, HealthSample

    eng = DetectionEngine(DetectConfig(), on_alert=[])
    rnd = random.Random(5)
    name = ".".join("".join(rnd.choice("abcdefghij234567") for _ in range(60)) for _ in range(4)) + ".t.io"
    pairs = [cut(dns_query_pkt(1 + i, "10.0.0.5", name), 256) for i in range(5)]
    eng.on_packets([f for f, _ in pairs], [s for _, s in pairs])
    st = eng.stats()
    assert st.blind == {"dns": 5} and st.to_dict()["blind"] == {"dns": 5}
    m = HealthMonitor()
    m.evaluate(HealthSample(frames_received=1), 0)
    r = m.evaluate(HealthSample(frames_received=6, blind_inputs=sum(st.blind.values())), 10**9)
    assert r.level == HealthLevel.WARN and any(i.code == "truncated_input" for i in r.issues)


# ---------------------------------------------------------------- Step 17: 挙動による検知(本物のフレーム → パーサ → フロー表 → 検知)
@pytest.fixture(scope="module")
def behavior_attacked():
    from netsentinel.detect import VolumeConfig

    cfg = DetectConfig(volume=VolumeConfig(min_bytes_out=4_000_000))  # 試験のフレーム数を抑えるため、しきい値だけ下げる
    return run(full_day(attacks=False, behavior=True), cfg)


def test_behavior_attacks_are_each_found_once(behavior_attacked) -> None:
    alerts, m = behavior_attacked
    found = sorted((a.detector, a.kind, a.src, a.dst, a.subject) for a in alerts)
    assert found == sorted([
        ("fanout", "many_peers", "10.0.0.19", "", ""),
        ("conn_fail", "repeated_short", "203.0.113.9", "10.0.0.2", "22/tcp"),
        ("volume", "high_upload", "10.0.0.20", "", ""),
        ("odd_packets", "odd_tcp_flags", "203.0.113.9", "10.0.0.4", ""),
        ("odd_packets", "udp_scan", "203.0.113.9", "10.0.0.21", ""),
    ]), found
    assert m.detect.stats().errors == 0 and m.detect.stats().disabled == ()
    for a in alerts:  # 標準の根拠が付いている
        assert {"observed", "threshold", "unit", "window_s"} <= set(a.details) and a.details["observed"] >= a.details["threshold"]


def test_behavior_alert_times_follow_the_traffic(behavior_attacked) -> None:
    from detect_traffic import T0

    alerts, _ = behavior_attacked
    t = {a.detector + "/" + a.kind: a.ts_ns / 1e9 - T0 for a in alerts}
    assert 900 <= t["fanout/many_peers"] <= 945  # 感染ホストの接続が続いている最中(900〜930 秒)に気づく
    assert 1000 <= t["conn_fail/repeated_short"] <= 1090
    assert 1100 <= t["volume/high_upload"] <= 1180  # 送り終わる(約 1,177 秒)前後で出る。フローの終了を待たない
    assert 1200 <= t["odd_packets/odd_tcp_flags"] <= 1210
    assert 1300 <= t["odd_packets/udp_scan"] <= 1320


def test_behavior_detectors_stay_quiet_on_normal_traffic_with_default_config() -> None:
    for seed in (1, 2, 3):
        alerts, m = run(full_day(attacks=False, seed=seed))
        assert alerts == [] and m.detect.stats().errors == 0
    alerts, _ = run(full_day(attacks=False, behavior=True))  # 既定のしきい値では、6 MB の送信は volume に届かない(他の 4 つは見つかる)
    assert {a.detector for a in alerts} == {"fanout", "conn_fail", "odd_packets"}


def test_disabling_behavior_detectors_leaves_no_aggregator_and_no_alerts() -> None:
    from netsentinel.detect import ConnFailConfig, FanoutConfig, OddPacketConfig, VolumeConfig

    off = DetectConfig(fanout=FanoutConfig(enabled=False), conn_fail=ConnFailConfig(enabled=False), volume=VolumeConfig(enabled=False),
                       odd_packets=OddPacketConfig(enabled=False))
    alerts, m = run(full_day(attacks=False, behavior=True), off)
    assert alerts == [] and m.detect.features is None
