"""Step 17 の挙動による検知(fanout / conn_fail / volume / long_conn / odd_packets): 陽性・陰性・境界・上限・根拠。"""

from __future__ import annotations

import pytest
from detect_builders import ACK, FIN, NS, RST, SYN, engine_with, flow, pkt, syn, synack

from netsentinel.core.models import Confidence, Direction, EndReason, Severity
from netsentinel.detect import (
    ConnFailConfig,
    DetectConfig,
    FanoutConfig,
    LongConnConfig,
    OddPacketConfig,
    VolumeConfig,
)
from netsentinel.detect.connfail import ConnFailDetector
from netsentinel.detect.fanout import FanoutDetector
from netsentinel.detect.longconn import LongConnDetector
from netsentinel.detect.oddpackets import OddPacketDetector, odd_flag_name
from netsentinel.detect.volume import VolumeDetector

HOST = "10.0.0.5"


def peer(i: int) -> str:
    return f"198.51.{100 + i // 250}.{i % 250 + 1}"


def run(factory, packets=(), flows=()):
    eng, sink = engine_with(factory)
    for i in range(0, len(packets), 50):
        eng.on_packets([], list(packets[i:i + 50]))
    for f in flows:
        eng.on_flow(f)
    eng.close()
    return sink.alerts, eng


# ---------------------------------------------------------------- fanout
def fan(cfg: FanoutConfig):
    return lambda emit, ctx: FanoutDetector(cfg, emit, ctx)


def test_fanout_detects_many_external_peers_including_answered_connections() -> None:
    pk = []
    for i in range(320):  # 約 32 秒に、320 台へ接続し、応答もある(port_scan では見えない)
        t = 1 + i * 0.1
        pk += [syn(t, HOST, peer(i)), synack(t + 0.01, peer(i), HOST)]
    alerts, _ = run(fan(FanoutConfig()), pk)
    [a] = alerts[:1]
    assert (a.detector, a.kind, a.src, a.dst) == ("fanout", "many_peers", HOST, "")
    assert a.details["observed"] == a.details["peers"] >= 300 and a.details["threshold"] == 300 and a.details["unit"] == "台"
    assert a.severity is Severity.MEDIUM and a.confidence is Confidence.LOW  # ぎりぎり超えただけ


def test_fanout_is_quiet_for_browsing_and_lan_traffic() -> None:
    pk = [syn(1 + i * 0.2, HOST, peer(i % 60)) for i in range(600)]  # 60 台に何度も
    pk += [syn(1 + i * 0.05, HOST, f"10.0.1.{i % 250 + 1}") for i in range(600)]  # LAN 内の 250 台(外部ではない)
    alerts, _ = run(fan(FanoutConfig()), pk)
    assert alerts == []


def test_fanout_boundary_and_severity_scale() -> None:
    cfg = FanoutConfig(min_peers=50)
    just_under = [syn(1 + i * 0.01, HOST, peer(i)) for i in range(49)]
    assert run(fan(cfg), just_under)[0] == []
    exactly = [syn(1 + i * 0.01, HOST, peer(i)) for i in range(50)]
    assert len(run(fan(cfg), exactly)[0]) >= 1
    many = [syn(1 + i * 0.01, HOST, peer(i)) for i in range(220)]
    a = run(fan(cfg), many)[0][-1]  # 調べるのは 5 秒ごと(と終了時)。このときは、終了時の 220 台(しきい値の 4.4 倍)
    assert a.severity is Severity.HIGH and a.confidence is Confidence.HIGH and a.details["observed"] >= 200


def test_fanout_window_forgets_old_peers() -> None:
    cfg = FanoutConfig(min_peers=50, window_s=60.0)
    pk = [syn(1 + i * 0.5, HOST, peer(i)) for i in range(150)]  # 75 秒かけて 150 台: 60 秒の窓では約 110 台 → しきい値を超える
    assert run(fan(cfg), pk)[0]
    slow = [syn(1 + i * 2.0, HOST, peer(i)) for i in range(150)]  # 300 秒で 150 台: 窓の中では約 30 台
    assert run(fan(cfg), slow)[0] == []


# ---------------------------------------------------------------- volume
def vol(cfg: VolumeConfig):
    return lambda emit, ctx: VolumeDetector(cfg, emit, ctx)


def test_volume_detects_a_big_upload_while_it_is_running_and_ignores_lan() -> None:
    cfg = VolumeConfig(window_s=60.0, min_bytes_out=5_000_000)
    up = [pkt(1 + i * 0.01, HOST, 40000, "198.51.100.9", 443, flags=ACK, payload=1400, wire=1500) for i in range(8000)]  # 12 MB を 80 秒で(60 秒の窓では最大 9 MB)
    alerts, _ = run(vol(cfg), up)
    assert alerts and alerts[0].kind == "high_upload" and alerts[0].src == HOST
    assert alerts[0].ts_ns < 80 * NS  # 送り終わる前に出る(フローの終了を待たない)
    assert alerts[0].details["unit"] == "バイト" and alerts[0].details["observed"] >= 5_000_000
    lan = [pkt(1 + i * 0.01, HOST, 40000, "10.0.0.20", 445, flags=ACK, payload=1400, wire=1500) for i in range(8000)]
    assert run(vol(cfg), lan)[0] == []  # NAS へのバックアップ(LAN の中)は数えない


def test_volume_is_quiet_below_the_threshold_and_downloads_do_not_count() -> None:
    cfg = VolumeConfig(window_s=60.0, min_bytes_out=5_000_000)
    small = [pkt(1 + i * 0.01, HOST, 40000, "198.51.100.9", 443, flags=ACK, payload=500, wire=600) for i in range(8000)]  # 4.8 MB
    assert run(vol(cfg), small)[0] == []
    down = [pkt(1 + i * 0.01, "198.51.100.9", 443, HOST, 40000, flags=ACK, payload=1400, wire=1500, direction=Direction.IN) for i in range(20000)]
    assert run(vol(cfg), down)[0] == []


# ---------------------------------------------------------------- conn_fail
def cf(cfg: ConnFailConfig):
    return lambda emit, ctx: ConnFailDetector(cfg, emit, ctx)


def test_conn_fail_rejected_connections() -> None:
    pk = []
    for i in range(80):
        t = 1 + i * 0.2
        pk += [syn(t, HOST, "198.51.100.9", dport=1000 + i), pkt(t + 0.01, "198.51.100.9", 1000 + i, HOST, 40000, flags=RST | ACK, direction=Direction.IN)]
    alerts, _ = run(cf(ConnFailConfig()), pk)
    a = alerts[0]
    assert (a.kind, a.src) == ("rejected", HOST) and a.details["fails"] >= 50 and a.details["features"]["fail_ratio"] >= 0.5


def test_conn_fail_ignores_resets_of_normal_traffic() -> None:
    pk = []
    for i in range(400):  # たくさん接続し、うまくいく。ときどき RST(全体の 15%)
        t = 1 + i * 0.1
        pk += [syn(t, HOST, peer(i % 30), sport=30000 + i), synack(t + 0.01, peer(i % 30), HOST, dport=30000 + i)]
        if i % 7 == 0:
            pk.append(pkt(t + 0.02, peer(i % 30), 443, HOST, 30000 + i, flags=RST, direction=Direction.IN))
    assert run(cf(ConnFailConfig(min_fails=20)), pk)[0] == []  # RST は 57 個あるが、試行の 15%


def ssh_flow(i: int, client="198.51.100.77", server=HOST, port=22, dur=2.0, base=0.0):
    return flow(client, server, sport=40000 + i, dport=port, start=base + i * 4.0, end=base + i * 4.0 + dur, c2s_packets=14, s2c_packets=14)


def test_conn_fail_repeated_short_connections_in_both_directions() -> None:
    inbound = [ssh_flow(i) for i in range(30)]  # 外 → 内の SSH を総当たり
    a = run(cf(ConnFailConfig()), flows=inbound)[0][0]
    assert (a.kind, a.src, a.dst, a.subject) == ("repeated_short", "198.51.100.77", HOST, "22/tcp") and a.details["observed"] >= 20
    outbound = [ssh_flow(i, client=HOST, server="198.51.100.88") for i in range(30)]  # 内 → 外
    assert run(cf(ConnFailConfig()), flows=outbound)[0][0].src == HOST


def test_conn_fail_repeated_short_negatives() -> None:
    cfg = ConnFailConfig()
    few = [ssh_flow(i) for i in range(19)]
    assert run(cf(cfg), flows=few)[0] == []  # 境界の 1 つ下
    assert run(cf(cfg), flows=[ssh_flow(i, dur=60.0) for i in range(40)])[0] == []  # 長い接続(普通の SSH セッション)
    assert run(cf(cfg), flows=[ssh_flow(i, port=443) for i in range(40)])[0] == []  # 対象外のポート
    slow = [flow("198.51.100.77", HOST, sport=40000 + i, dport=22, start=i * 20.0, end=i * 20.0 + 2) for i in range(40)]
    assert run(cf(cfg), flows=slow)[0] == []  # 120 秒に 6 回
    unanswered = [flow("198.51.100.77", HOST, sport=40000 + i, dport=22, start=i * 2.0, end=i * 2.0 + 1, answered=False) for i in range(40)]
    assert run(cf(cfg), flows=unanswered)[0] == []  # 応答が無い探りは port_scan の仕事
    udp = [flow("198.51.100.77", HOST, sport=40000 + i, dport=22, proto=17, start=i * 2.0, end=i * 2.0 + 1) for i in range(40)]
    assert run(cf(cfg), flows=udp)[0] == []


def test_conn_fail_state_is_bounded() -> None:
    cfg = ConnFailConfig(max_keys=50)
    flows = [flow(f"198.51.{i // 250}.{i % 250 + 1}", HOST, sport=40000, dport=22, start=i, end=i + 1) for i in range(2000)]
    _, eng = run(cf(cfg), flows=flows)
    assert eng.stats().tracked["conn_fail"] <= 50


# ---------------------------------------------------------------- long_conn
def lc(cfg: LongConnConfig):
    return lambda emit, ctx: LongConnDetector(cfg, emit, ctx)


def seg(n: int, *, flow_id=7, server="198.51.100.9", port=443, last=False, client=HOST):
    f = flow(client, server, dport=port, start=n * 1800.0, end=(n + 1) * 1800.0, flow_id=flow_id)
    from dataclasses import replace
    return replace(f, segment=n, end_reason=EndReason.CLOSED if last else EndReason.ACTIVE_TIMEOUT)


def test_long_conn_counts_from_the_first_segment_and_alerts_once_per_cooldown() -> None:
    cfg = LongConnConfig(enabled=True, min_duration_s=3 * 3600.0)
    alerts, _ = run(lc(cfg), flows=[seg(i) for i in range(10)])  # 5 時間
    assert len(alerts) == 1 and alerts[0].kind == "long_lived"  # 3 時間を超えた最初の区切りで 1 回(あとは cooldown で 1 件にまとまる)
    a = alerts[0]
    assert (a.src, a.dst, a.subject, a.severity, a.confidence) == (HOST, "198.51.100.9", "443/tcp", Severity.LOW, Confidence.LOW)
    assert a.details["observed"] >= 3 * 3600


def test_long_conn_negatives_and_forgetting() -> None:
    cfg = LongConnConfig(enabled=True, min_duration_s=3 * 3600.0, ignore_ports=(993,))
    assert run(lc(cfg), flows=[seg(i) for i in range(5)])[0] == []  # 2.5 時間
    assert run(lc(cfg), flows=[seg(i, port=993) for i in range(10)])[0] == []  # 除外したポート
    assert run(lc(cfg), flows=[seg(i, client="10.0.0.6", server="10.0.0.7") for i in range(10)])[0] == []  # 内部どうし
    alerts, eng = run(lc(cfg), flows=[seg(i) for i in range(3)] + [seg(3, last=True)])
    assert alerts == [] and eng.stats().tracked["long_conn"] == 0  # 終わったフローは忘れる
    _, eng2 = run(lc(LongConnConfig(enabled=True, max_flows=20)), flows=[seg(0, flow_id=i) for i in range(500)])
    assert eng2.stats().tracked["long_conn"] <= 20


# ---------------------------------------------------------------- odd_packets
def op(cfg: OddPacketConfig):
    return lambda emit, ctx: OddPacketDetector(cfg, emit, ctx)


def test_odd_flag_names() -> None:
    assert [odd_flag_name(f) for f in (0, 0x03, 0x06, 0x29, 0x02, 0x10, 0x12, 0x11, 0x18, 0x04)] == ["NULL", "SYN+FIN", "SYN+RST", "XMAS", "", "", "", "", "", ""]


@pytest.mark.parametrize("flags,name", [(0, "NULL"), (0x29, "XMAS"), (SYN | FIN, "SYN+FIN"), (SYN | RST, "SYN+RST")])
def test_odd_tcp_flags_detected(flags, name) -> None:
    pk = [pkt(1 + i * 0.1, "203.0.113.9", 40000 + i, HOST, 1000 + i, flags=flags) for i in range(8)]
    alerts, _ = run(op(OddPacketConfig()), pk)
    a = alerts[0]
    assert (a.kind, a.src, a.dst) == ("odd_tcp_flags", "203.0.113.9", HOST) and a.details["kinds"] == [name] and a.details["packets"] >= 5


def test_odd_tcp_flags_negatives() -> None:
    cfg = OddPacketConfig()
    assert run(op(cfg), [pkt(1 + i * 0.1, "203.0.113.9", 40000, HOST, 22, flags=0) for i in range(4)])[0] == []  # 境界の 1 つ下
    assert run(op(cfg), [pkt(1 + i * 20, "203.0.113.9", 40000, HOST, 22, flags=0) for i in range(20)])[0] == []  # 窓(60 秒)の中では 4 個以下
    normal = [pkt(1 + i * 0.01, "203.0.113.9", 40000, HOST, 22, flags=f) for i in range(100) for f in (SYN, SYN | ACK, ACK, FIN | ACK, RST, RST | ACK, 0x18)]
    assert run(op(cfg), normal)[0] == []
    cut = [pkt(1 + i * 0.1, "203.0.113.9", 40000, HOST, 22, flags=0, pflags=1) for i in range(20)]  # F_TRUNCATED: フラグを信用できない
    assert run(op(cfg), cut)[0] == []
    unparsed = [pkt(1 + i * 0.1, "203.0.113.9", 40000, HOST, 22, flags=0, payload_off=0) for i in range(20)]
    assert run(op(cfg), unparsed)[0] == []


def icmp_unreach(t: float, responder: str, scanner: str, *, v6: bool = False):
    s = pkt(t, responder, 0, scanner, 0, proto=58 if v6 else 1, direction=Direction.OUT)
    return s._replace(icmp_type=1 if v6 else 3, icmp_code=4 if v6 else 3, payload_off=54)


@pytest.mark.parametrize("v6", [False, True])
def test_udp_scan_from_port_unreachable_replies(v6) -> None:
    resp, scan = ("2001:db8::5", "2001:db8::9") if v6 else (HOST, "203.0.113.9")
    alerts, _ = run(op(OddPacketConfig()), [icmp_unreach(1 + i * 0.1, resp, scan, v6=v6) for i in range(40)])
    a = alerts[0]
    assert (a.kind, a.src, a.dst) == ("udp_scan", scan, resp)  # 送信元 = スキャンした側
    assert a.details["observed"] >= 30 and a.details["unit"] == "個"


def test_udp_scan_negatives() -> None:
    cfg = OddPacketConfig()
    assert run(op(cfg), [icmp_unreach(1 + i * 0.1, HOST, "203.0.113.9") for i in range(29)])[0] == []
    many_targets = [icmp_unreach(1 + i * 0.1, HOST, f"203.0.113.{i % 200 + 1}") for i in range(200)]  # 相手がバラバラ(1 組あたり 1 個)
    assert run(op(cfg), many_targets)[0] == []
    other_code = [icmp_unreach(1 + i * 0.1, HOST, "203.0.113.9")._replace(icmp_code=1) for i in range(100)]  # host unreachable
    assert run(op(cfg), other_code)[0] == []


def test_odd_packets_state_is_bounded() -> None:
    cfg = OddPacketConfig(max_sources=100)
    pk = [pkt(1 + i * 0.001, f"203.{i // 60000}.{i // 250 % 250}.{i % 250 + 1}", 40000, HOST, 22, flags=0) for i in range(5000)]
    pk += [icmp_unreach(10 + i * 0.001, HOST, f"203.1.{i // 250}.{i % 250 + 1}") for i in range(3000)]
    _, eng = run(op(cfg), pk)
    assert eng.stats().tracked["odd_packets"] <= 200


# ---------------------------------------------------------------- 全体
def test_default_config_enables_all_but_long_conn_and_new_detectors_have_no_response_rule() -> None:
    cfg = DetectConfig()
    assert [c.enabled for c in (cfg.fanout, cfg.conn_fail, cfg.volume, cfg.long_conn, cfg.odd_packets)] == [True, True, True, False, True]
    from netsentinel.response.config import ResponseConfig

    for det in ("fanout", "conn_fail", "volume", "long_conn", "odd_packets"):
        assert ResponseConfig().rule(det) is None  # 自動対処につながらない(検知・判断・遮断の責務は分けたまま)


@pytest.mark.parametrize("bad", [{"min_peers": 1}, {"window_s": 0}])
def test_fanout_config_validation(bad) -> None:
    with pytest.raises(ValueError):
        FanoutConfig(**bad)


def test_other_config_validation() -> None:
    for cls, bad in [(ConnFailConfig, {"min_fail_ratio": 0}), (ConnFailConfig, {"repeat_ports": (0,)}), (ConnFailConfig, {"min_repeats": 1}),
                     (VolumeConfig, {"min_bytes_out": 0}), (LongConnConfig, {"max_flows": 0}), (OddPacketConfig, {"min_unreachable": 1})]:
        with pytest.raises(ValueError):
            cls(**bad)


def test_engine_keeps_a_feature_aggregator_only_when_a_detector_needs_it() -> None:
    from netsentinel.detect import DetectionEngine

    assert DetectionEngine(DetectConfig()).features is not None
    off = DetectConfig(fanout=FanoutConfig(enabled=False), conn_fail=ConnFailConfig(enabled=False), volume=VolumeConfig(enabled=False))
    assert DetectionEngine(off).features is None  # 使う検知器が無ければ、集計の費用はかけない


def test_final_second_is_evaluated_on_close_and_each_host_is_checked_once_per_second() -> None:
    cfg = FanoutConfig(min_peers=20)
    seen: list[int] = []

    class Spy(FanoutDetector):
        def on_features(self, features, hosts, now_ns):
            seen.append(len(hosts))
            super().on_features(features, hosts, now_ns)

    pk = [syn(5 + i * 0.01, HOST, peer(i)) for i in range(25)]  # 全部が 1 秒の中: 秒をまたがないので、閉じるときに初めて調べられる
    alerts, _ = run(lambda emit, ctx: Spy(cfg, emit, ctx), pk)
    assert len(alerts) == 1 and seen == [1]
