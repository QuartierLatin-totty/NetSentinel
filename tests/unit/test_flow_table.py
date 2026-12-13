"""FlowTable: キー・TCP 状態・タイムアウト・上限・exporter(パケットは PacketSummary を直接組んで流す)。"""

from __future__ import annotations

import io
import json

import pytest
from flow_builders import ACK, C, FIN, NS, RST, S, SYN, c2s, handshake, pkt, s2c, teardown

from netsentinel.core.models import Direction, EndReason, TcpState
from netsentinel.core.models.packet import F_FRAGMENT, F_LATER_FRAGMENT, F_MALFORMED, F_TRUNCATED
from netsentinel.flow import FlowConfig, FlowTable, JsonLinesExporter, ListExporter


def run(packets, config: FlowConfig | None = None, *, close: bool = True) -> tuple[FlowTable, ListExporter]:
    exporter = ListExporter()
    table = FlowTable([exporter], config)
    table.on_packets([None] * len(packets), packets)  # type: ignore[list-item]  # frames は使わない
    if close:
        table.close()
    return table, exporter


def only(exporter: ListExporter):
    assert len(exporter.records) == 1, exporter.records
    return exporter.records[0]


# ============ キーと向き ============


def test_both_directions_make_one_flow_with_per_direction_counters() -> None:
    _, ex = run([pkt(0, C, 5000, S, 53, proto=17, payload=30), pkt(0.1, S, 53, C, 5000, proto=17, payload=100),
                 pkt(0.2, C, 5000, S, 53, proto=17, payload=40)])
    r = only(ex)
    assert (r.client_ip, r.client_port, r.server_ip, r.server_port) == (C, 5000, S, 53)
    assert (r.c2s_packets, r.s2c_packets, r.c2s_payload, r.s2c_payload) == (2, 1, 70, 100)
    assert (r.c2s_bytes, r.s2c_bytes) == (84 + 94, 154)
    assert r.answered and r.packets == 3 and r.bytes == 84 + 94 + 154 and r.payload == 170
    assert (r.start_ns, r.end_ns) == (0, round(0.2 * NS)) and r.duration_s == pytest.approx(0.2)


def test_client_is_whoever_spoke_first_even_when_it_is_the_larger_address() -> None:
    _, ex = run([pkt(0, "10.0.0.9", 40000, "10.0.0.1", 80, proto=17), pkt(0.1, "10.0.0.1", 80, "10.0.0.9", 40000, proto=17)])
    r = only(ex)
    assert (r.client_ip, r.server_ip, r.c2s_packets, r.s2c_packets) == ("10.0.0.9", "10.0.0.1", 1, 1)


def test_key_separates_proto_vlan_ports_and_ip_version() -> None:
    packets = [
        pkt(0, C, 1, S, 2, proto=17), pkt(0, C, 1, S, 2, proto=6, flags=ACK), pkt(0, C, 1, S, 2, proto=17, vlan=10),
        pkt(0, C, 1, S, 3, proto=17), pkt(0, "2001:db8::1", 1, "2001:db8::2", 2, proto=17),
    ]
    table, ex = run(packets)
    assert len(ex.records) == 5 and table.stats().flows_created == 5
    assert {r.vlan for r in ex.records} == {-1, 10} and {r.ip_version for r in ex.records} == {4, 6}


def test_ipv6_flow_addresses_round_trip() -> None:
    _, ex = run([pkt(0, "2001:db8::1", 1000, "2001:db8::2", 53, proto=17), pkt(1, "2001:db8::2", 53, "2001:db8::1", 1000, proto=17)])
    r = only(ex)
    assert (r.client_ip, r.server_ip, r.ip_version) == ("2001:db8::1", "2001:db8::2", 6)


def test_portless_protocols_use_port_zero() -> None:
    _, ex = run([pkt(0, C, 0, S, 0, proto=1, payload_off=42), pkt(1, S, 0, C, 0, proto=1, payload_off=42)])
    r = only(ex)
    assert (r.proto, r.client_port, r.server_port, r.tcp_state) == (1, 0, 0, TcpState.NONE) and r.answered


def test_same_address_on_both_sides_is_distinguished_by_port() -> None:
    _, ex = run([pkt(0, C, 5000, C, 80, proto=17), pkt(1, C, 80, C, 5000, proto=17)])
    r = only(ex)
    assert (r.client_port, r.server_port, r.c2s_packets, r.s2c_packets) == (5000, 80, 1, 1)


def test_non_ip_packets_are_ignored_and_counted() -> None:
    arp = pkt(0, C, 0, S, 0, proto=0)._replace(ip_version=0)
    table, ex = run([arp, arp, c2s(1, ACK)])
    assert table.stats().ignored_non_ip == 2 and table.stats().packets == 1 and len(ex.records) == 1


def test_loopback_in_copies_are_dropped_only_for_configured_ifindexes() -> None:
    cfg = FlowConfig(loopback_ifindexes=frozenset({1}))
    p_out = c2s(0, SYN, seq=1, direction=Direction.OUT, ifindex=1)
    p_in = c2s(0, SYN, seq=1, direction=Direction.IN, ifindex=1)
    other_in = c2s(0, SYN, seq=1, direction=Direction.IN, ifindex=2, sport=6000)
    table, ex = run([p_out, p_in, other_in], cfg)
    st = table.stats()
    assert st.ignored_loopback_dup == 1 and st.packets == 2 and len(ex.records) == 2
    assert sorted(r.c2s_packets for r in ex.records) == [1, 1]
    table2, ex2 = run([p_out, p_in])  # 設定なし: 2 回数える(重複は利用者が知っておく必要がある)
    assert only(ex2).c2s_packets == 2 and table2.stats().ignored_loopback_dup == 0


# ============ TCP の状態 ============


def states_after(packets) -> list[TcpState]:
    table = FlowTable([ListExporter()])
    out = []
    for p in packets:
        table.process(p)
        out.append(table.snapshot()[0].tcp_state)
    return out


def test_normal_connection_lifecycle() -> None:
    packets = handshake(0) + [c2s(1, ACK | 8, payload=100, seq=1001), s2c(1.1, ACK, ack=1101)] + teardown(2)
    assert states_after(packets) == [
        TcpState.SYN_SENT, TcpState.SYN_RECEIVED, TcpState.ESTABLISHED, TcpState.ESTABLISHED, TcpState.ESTABLISHED,
        TcpState.FIN_WAIT, TcpState.FIN_WAIT, TcpState.CLOSED, TcpState.CLOSED]
    _, ex = run(packets)
    r = only(ex)
    assert (r.syn_count, r.fin_count, r.rst_count, r.midstream, r.answered) == (1, 2, 0, False, True)
    assert r.c2s_payload == 100 and r.s2c_payload == 0
    assert r.c2s_tcp_flags == SYN | ACK | 8 | FIN and r.s2c_tcp_flags == SYN | ACK | FIN


def test_synack_seen_first_makes_the_receiver_the_client() -> None:
    _, ex = run([s2c(0, SYN | ACK, seq=5000, ack=1001), c2s(0.001, ACK, seq=1001, ack=5001)])
    r = only(ex)
    assert (r.client_ip, r.client_port, r.server_port) == (C, 50000, 443)
    assert r.tcp_state is TcpState.ESTABLISHED and not r.midstream
    assert r.c2s_packets == 1 and r.s2c_packets == 1


def test_midstream_pickup_is_flagged_and_established() -> None:
    table, ex = run([s2c(0, ACK, payload=500), c2s(0.1, ACK)])
    r = only(ex)
    assert r.midstream and r.tcp_state is TcpState.ESTABLISHED
    assert (r.client_ip, r.client_port) == (S, 443)  # 推定: 最初に見た送り手を client とする(midstream が付く)
    assert table.stats().midstream == 1


def test_refused_connection_is_reset_and_answered() -> None:
    table, ex = run([c2s(0, SYN, seq=1), s2c(0.001, RST | ACK, ack=2)], close=False)
    assert table.snapshot()[0].tcp_state is TcpState.RESET and table.snapshot()[0].answered
    table.tick(round(11 * NS))
    r = only(ex)
    assert r.end_reason is EndReason.RESET and r.rst_count == 1 and r.syn_count == 1


def test_lone_rst_creates_a_reset_midstream_flow() -> None:
    _, ex = run([c2s(0, RST)])
    r = only(ex)
    assert r.tcp_state is TcpState.RESET and r.midstream and not r.answered


def test_one_sided_fin_is_fin_wait_and_a_retransmitted_fin_does_not_close() -> None:
    table, _ = run(handshake(0) + [c2s(1, FIN | ACK), c2s(1.5, FIN | ACK)], close=False)
    assert table.snapshot()[0].tcp_state is TcpState.FIN_WAIT
    table.process(s2c(2, FIN | ACK))
    assert table.snapshot()[0].tcp_state is TcpState.CLOSED


def test_rst_after_fin_wait_resets_and_late_packets_do_not_change_the_final_state() -> None:
    table, _ = run(handshake(0) + [c2s(1, FIN | ACK), s2c(1.1, RST)], close=False)
    assert table.snapshot()[0].tcp_state is TcpState.RESET
    table.process(c2s(1.2, FIN | ACK))
    table.process(s2c(1.3, FIN | ACK))
    assert table.snapshot()[0].tcp_state is TcpState.RESET


def test_ack_from_server_without_seeing_synack_still_establishes() -> None:
    assert states_after([c2s(0, SYN, seq=1), s2c(0.1, ACK)])[-1] is TcpState.ESTABLISHED


def test_syn_scan_leaves_an_unanswered_syn_sent_record() -> None:
    table, ex = run([c2s(0, SYN, seq=1, dport=22)], close=False)
    assert table.stats().flows_unanswered == 1
    table.tick(round(29.9 * NS))
    assert not ex.records
    table.tick(round(30 * NS))
    r = only(ex)
    assert (r.end_reason, r.tcp_state, r.answered, r.syn_count, r.s2c_packets) == (EndReason.IDLE_TIMEOUT, TcpState.SYN_SENT, False, 1, 0)


def test_syn_retransmission_is_the_same_flow() -> None:
    table, ex = run([c2s(0, SYN, seq=77), c2s(1, SYN, seq=77), c2s(3, SYN, seq=77)])
    r = only(ex)
    assert r.syn_count == 3 and r.c2s_packets == 3 and table.stats().restarted == 0


def test_new_syn_after_close_restarts_the_flow() -> None:
    table, ex = run(handshake(0) + teardown(1) + [c2s(2, SYN, seq=9000)], close=False)
    assert [r.end_reason for r in ex.records] == [EndReason.RESTART] and ex.records[0].tcp_state is TcpState.CLOSED
    snap = table.snapshot()
    assert len(snap) == 1 and snap[0].tcp_state is TcpState.SYN_SENT and snap[0].flow_id != ex.records[0].flow_id
    assert table.stats().restarted == 1 and snap[0].packets == 1


def test_syn_with_a_different_isn_restarts_even_without_seeing_the_close() -> None:
    table, ex = run(handshake(0) + [c2s(5, SYN, seq=424242)], close=False)
    assert [r.end_reason for r in ex.records] == [EndReason.RESTART] and ex.records[0].tcp_state is TcpState.ESTABLISHED
    assert table.snapshot()[0].c2s_packets == 1


def test_late_retransmitted_syn_with_the_same_isn_does_not_restart() -> None:
    table, ex = run(handshake(0) + [c2s(0.5, SYN, seq=1000)], close=False)
    assert not ex.records and table.snapshot()[0].tcp_state is TcpState.ESTABLISHED and table.snapshot()[0].syn_count == 2


def test_syn_ack_from_the_server_never_restarts() -> None:
    table, ex = run(handshake(0) + [s2c(0.5, SYN | ACK, seq=5000, ack=1001)], close=False)
    assert not ex.records


def test_unreadable_tcp_headers_do_not_drive_the_state_machine() -> None:
    cut = pkt(0, C, 0, S, 0, proto=6, flags=0, payload_off=0, pflags=F_TRUNCATED)
    _, ex = run([cut, cut])
    r = only(ex)
    assert r.tcp_state is TcpState.NONE and not r.midstream and r.anomalous_packets == 2 and r.c2s_packets == 2


def test_later_fragments_are_counted_under_their_own_portless_key() -> None:
    first = pkt(0, C, 5000, S, 53, proto=17, pflags=F_FRAGMENT, payload=1400)
    later = pkt(0.001, C, 0, S, 0, proto=17, pflags=F_FRAGMENT | F_LATER_FRAGMENT, payload=600, payload_off=34)
    _, ex = run([first, later])
    assert len(ex.records) == 2 and all(r.anomalous_packets == 1 for r in ex.records)


def test_anomalous_packets_are_counted() -> None:
    _, ex = run([pkt(0, C, 1, S, 2, proto=17, pflags=F_MALFORMED), pkt(0, C, 1, S, 2, proto=17), pkt(0, C, 1, S, 2, proto=17, pflags=F_TRUNCATED)])
    assert only(ex).anomalous_packets == 2


# ============ タイムアウト ============


def test_idle_timeouts_by_kind() -> None:
    cfg = FlowConfig()
    udp = [pkt(0, C, 1, S, 2, proto=17), pkt(0.1, S, 2, C, 1, proto=17)]  # 応答あり: 60 秒
    tcp = handshake(0, sport=2000)  # 応答あり: 300 秒
    table = FlowTable([ex := ListExporter()], cfg)
    for p in udp + tcp:
        table.process(p)
    table.tick(round(60.0 * NS))  # UDP の最後は 0.1 秒 → 60.1 秒で期限
    assert not ex.records
    table.tick(round(60.2 * NS))
    assert [r.proto for r in ex.records] == [17] and ex.records[0].end_reason is EndReason.IDLE_TIMEOUT
    table.tick(round(300.0 * NS))
    assert len(ex.records) == 1
    table.tick(round(300.003 * NS))
    assert len(ex.records) == 2 and ex.records[1].proto == 6 and ex.records[1].tcp_state is TcpState.ESTABLISHED


def test_closed_flow_lingers_then_reports_closed_and_absorbs_the_final_ack() -> None:
    table, ex = run(handshake(0) + teardown(1)[:3], close=False)
    table.process(c2s(1.003, ACK))  # 最後の ACK(余韻の間なので、同じフローに数える)
    table.tick(round(10 * NS))
    assert not ex.records
    table.tick(round(11.1 * NS))
    r = only(ex)
    assert r.end_reason is EndReason.CLOSED and r.c2s_packets == 2 + 1 + 1 and r.tcp_state is TcpState.CLOSED


def test_expiry_is_driven_by_packet_time_without_tick() -> None:
    table, ex = run([c2s(0, SYN, seq=1, sport=1111), pkt(0.5, C, 9, S, 9, proto=17)], close=False)
    for t in range(1, 40):
        table.on_packets([None], [pkt(t, C, 9, S, 9, proto=17)])  # type: ignore[list-item]
    assert [r.client_port for r in ex.records] == [1111] and ex.records[0].end_reason is EndReason.IDLE_TIMEOUT


def test_clock_never_goes_backwards_and_out_of_order_packets_extend_the_flow_start() -> None:
    table, _ = run([c2s(10, ACK), c2s(5, ACK)], close=False)
    r = table.snapshot()[0]
    assert (r.start_ns, r.end_ns) == (5 * NS, 10 * NS)
    table.tick(1)  # 古い時刻の tick は時計を戻さない
    assert table.stats().exported == 0 and len(table) == 1


def test_active_timeout_splits_long_flows_without_losing_anything() -> None:
    cfg = FlowConfig(active_timeout_s=100, other_idle_timeout_s=1000)
    packets = [pkt(0, C, 1, S, 2, proto=17, payload=10), pkt(0.1, S, 2, C, 1, proto=17, payload=5)]
    packets += [pkt(t, C, 1, S, 2, proto=17, payload=10) for t in range(10, 450, 10)]
    table, ex = run(packets, cfg)
    assert [r.segment for r in ex.records] == [0, 1, 2, 3, 4] and len({r.flow_id for r in ex.records}) == 1
    assert [r.end_reason for r in ex.records] == [EndReason.ACTIVE_TIMEOUT] * 4 + [EndReason.SHUTDOWN]
    assert sum(r.packets for r in ex.records) == len(packets) and sum(r.payload for r in ex.records) == 10 * 45 + 5
    assert all(r.start_ns <= r.end_ns for r in ex.records)
    assert ex.records[1].start_ns >= ex.records[0].end_ns
    assert all(r.answered for r in ex.records)  # 応答を見た事実は、区切っても引き継ぐ


def test_active_timeout_keeps_tcp_state() -> None:
    cfg = FlowConfig(active_timeout_s=10)
    table, ex = run(handshake(0) + [c2s(20, ACK)], cfg, close=False)
    assert ex.records[0].end_reason is EndReason.ACTIVE_TIMEOUT
    snap = table.snapshot()[0]
    assert snap.tcp_state is TcpState.ESTABLISHED and snap.segment == 1 and snap.packets == 1 and not snap.midstream


# ============ 上限 ============


def test_table_never_exceeds_max_flows_and_evicts_the_least_recently_seen() -> None:
    cfg = FlowConfig(max_flows=5, max_unanswered=5)
    table = FlowTable([ex := ListExporter()], cfg)
    for i in range(5):
        table.process(pkt(i, C, 1000 + i, S, 80, proto=17))
    table.process(pkt(5, C, 1000, S, 80, proto=17))  # 1000 を使い直す → 1001 が最も古くなる
    table.process(pkt(6, C, 2000, S, 80, proto=17))
    assert len(table) == 5 and [r.client_port for r in ex.records] == [1001]
    assert ex.records[0].end_reason is EndReason.EVICTED and table.stats().evicted == 1


def test_syn_flood_cannot_evict_established_connections() -> None:
    cfg = FlowConfig(max_flows=200, max_unanswered=50)
    table = FlowTable([ex := ListExporter()], cfg)
    for i in range(100):
        for p in handshake(0, sport=10000 + i):
            table.process(p)
    for i in range(5000):  # 偽装した送信元からの SYN flood
        table.process(pkt(1 + i * 0.001, f"172.16.{i // 250}.{i % 250 + 1}", 1234, S, 443, flags=SYN, seq=i))
        st = table.stats()
        assert st.flows_active <= 200 and st.flows_unanswered <= 50
    established = [r for r in table.snapshot() if r.answered]
    assert len(established) == 100 and all(r.tcp_state is TcpState.ESTABLISHED for r in established)
    assert table.stats().evicted == 5000 - 50 and all(not r.answered for r in ex.records)
    for i in range(100):  # 成立した通信は、攻撃の最中でも数え続けられる
        table.process(c2s(6, ACK, sport=10000 + i, payload=1))
    assert sum(r.c2s_payload for r in table.snapshot()) == 100


def test_when_full_of_established_flows_the_oldest_one_goes_first() -> None:
    cfg = FlowConfig(max_flows=3, max_unanswered=2)
    table = FlowTable([ex := ListExporter()], cfg)
    for i in range(3):
        for p in handshake(i, sport=3000 + i):
            table.process(p)
    for p in handshake(10, sport=4000):
        table.process(p)
    assert [r.client_port for r in ex.records] == [3000] and ex.records[0].end_reason is EndReason.EVICTED
    assert len(table) == 3


@pytest.mark.parametrize("kwargs", [dict(max_flows=0), dict(max_unanswered=0), dict(max_flows=5, max_unanswered=6),
                                    dict(tcp_idle_timeout_s=0), dict(closed_linger_s=-1), dict(sweep_interval_s=0)])
def test_invalid_config_is_rejected(kwargs) -> None:
    with pytest.raises(ValueError):
        FlowConfig(**kwargs)


# ============ exporter ============


class Boom:
    def __init__(self, fail_calls: set[int] | None = None) -> None:
        self.calls, self.fail_calls, self.closed, self.records = 0, fail_calls, 0, []

    def on_flow(self, record) -> None:
        self.calls += 1
        if self.fail_calls is None or self.calls in self.fail_calls:
            raise RuntimeError("boom")
        self.records.append(record)

    def close(self) -> None:
        self.closed += 1


def test_failing_exporter_is_isolated_and_disabled_after_consecutive_failures(caplog) -> None:
    good, bad = ListExporter(), Boom()
    table = FlowTable([bad, good], max_exporter_errors=3)
    for i in range(10):
        table.process(pkt(i, C, 1000 + i, S, 80, proto=17))
    table.close()
    assert len(good.records) == 10 and bad.calls == 3
    st = table.stats()
    assert st.exporter_errors == {"Boom": 3} and st.disabled_exporters == ("Boom",)


def test_exporter_success_resets_the_failure_streak_and_same_names_are_numbered() -> None:
    flaky = Boom({1, 2, 4, 5})
    table = FlowTable([flaky, Boom()], max_exporter_errors=3)
    for i in range(5):
        table.process(pkt(i, C, 1000 + i, S, 80, proto=17))
    table.close()
    st = table.stats()
    assert flaky.calls == 5 and "Boom" not in st.disabled_exporters and st.disabled_exporters == ("Boom#2",)


def test_close_flushes_everything_once_in_flow_id_order_and_closes_exporters() -> None:
    table, ex = run([pkt(i, C, 1000 + i, S, 80, proto=17) for i in range(5)], close=False)
    table.close()
    table.close()
    assert [r.flow_id for r in ex.records] == [1, 2, 3, 4, 5] and {r.end_reason for r in ex.records} == {EndReason.SHUTDOWN}
    assert ex.closed and len(table) == 0 and table.stats().exported == 5


def test_snapshot_does_not_change_state_and_has_no_end_reason() -> None:
    table, ex = run(handshake(0), close=False)
    a, b = table.snapshot(), table.snapshot()
    assert a == b and a[0].end_reason is None and not ex.records and a[0].packets == 3


def test_list_exporter_limit_and_json_lines() -> None:
    small, buf = ListExporter(max_records=2), io.StringIO()
    table = FlowTable([small, JsonLinesExporter(buf)])
    for i in range(4):
        table.process(pkt(i, C, 1000 + i, S, 80, proto=17, payload=i))
    table.close()
    assert [r.client_port for r in small.records] == [1002, 1003] and small.dropped == 2
    lines = buf.getvalue().strip().split("\n")
    rows = [json.loads(line) for line in lines]
    assert [r["client_port"] for r in rows] == [1000, 1001, 1002, 1003]
    assert rows[0]["client"] == C and rows[0]["end_reason"] == "SHUTDOWN" and rows[3]["c2s_payload"] == 3
    assert rows[0]["tcp_state"] == "NONE" and rows[0]["answered"] is False


def test_json_lines_exporter_writes_a_file(tmp_path) -> None:
    path = tmp_path / "flows.jsonl"
    table = FlowTable([JsonLinesExporter(path)])
    table.process(pkt(0, C, 1, S, 2, proto=17))
    table.close()
    assert json.loads(path.read_text().strip())["server_port"] == 2


# ============ 境界値(ちょうどの時刻・同じ値) ============


def test_port_reuse_with_the_same_isn_after_close_still_restarts() -> None:
    table, ex = run(handshake(0) + teardown(1) + [c2s(2, SYN, seq=1000)], close=False)  # ISN が前回と同じ
    assert [r.end_reason for r in ex.records] == [EndReason.RESTART]
    assert table.snapshot()[0].packets == 1


def test_syn_with_rst_is_not_treated_as_a_new_connection() -> None:
    table, ex = run(handshake(0) + [c2s(1, SYN | RST, seq=999)], close=False)
    assert not ex.records and table.snapshot()[0].tcp_state is TcpState.RESET


@pytest.mark.parametrize(("setup", "timeout"), [
    ("udp", 60.0), ("tcp", 300.0), ("unanswered", 30.0), ("closed", 10.0), ("reset", 10.0)])
def test_each_timeout_fires_at_exactly_its_duration_and_not_a_nanosecond_before(setup: str, timeout: float) -> None:
    if setup == "udp":
        packets = [pkt(0, C, 1, S, 2, proto=17), pkt(0, S, 2, C, 1, proto=17)]
    elif setup == "tcp":
        packets = handshake(0)[:2] + [c2s(0, ACK)]
    elif setup == "unanswered":
        packets = [pkt(0, C, 1, S, 2, proto=17)]
    elif setup == "closed":
        packets = handshake(0)[:2] + [c2s(0, FIN | ACK), s2c(0, FIN | ACK)]
    else:
        packets = [c2s(0, SYN, seq=1), s2c(0, RST | ACK)]
    packets = [p._replace(ts_ns=0) for p in packets]
    table, ex = run(packets, close=False)
    edge = round(timeout * NS)
    table.tick(edge - 1)
    assert not ex.records, setup
    table.tick(edge)
    assert len(ex.records) == 1, setup
    expected = {"closed": EndReason.CLOSED, "reset": EndReason.RESET}.get(setup, EndReason.IDLE_TIMEOUT)
    assert ex.records[0].end_reason is expected


def test_active_timeout_fires_at_exactly_its_duration() -> None:
    cfg = FlowConfig(active_timeout_s=100, other_idle_timeout_s=1000)
    table, ex = run([pkt(0, C, 1, S, 2, proto=17), pkt(99.999999999, C, 1, S, 2, proto=17)], cfg, close=False)
    assert not ex.records
    table.process(pkt(0, C, 1, S, 2, proto=17, ts_ns=100 * NS))
    assert [r.end_reason for r in ex.records] == [EndReason.ACTIVE_TIMEOUT] and ex.records[0].packets == 2
    assert table.snapshot()[0].packets == 1 and table.snapshot()[0].start_ns == 100 * NS


def test_new_flow_starts_in_the_unanswered_pool_and_moves_on_the_first_reply_only() -> None:
    table, _ = run([pkt(0, C, 1, S, 2, proto=17), pkt(1, C, 1, S, 2, proto=17)], close=False)
    assert table.stats().flows_unanswered == 1
    table.process(pkt(2, S, 2, C, 1, proto=17))
    assert table.stats().flows_unanswered == 0 and len(table) == 1


def test_client_flip_does_not_count_as_a_reply() -> None:
    table, ex = run([s2c(0, SYN | ACK, seq=5), s2c(1, ACK)], close=False)
    assert table.stats().flows_unanswered == 1 and not table.snapshot()[0].answered


def test_a_late_packet_or_an_old_tick_never_moves_the_clock_backwards() -> None:
    table = FlowTable([ex := ListExporter()])
    table.process(pkt(0, C, 1, S, 2, proto=17))  # 応答なし(30 秒で期限)
    table.process(pkt(40, C, 5, S, 6, proto=17))  # 時計は 40 秒
    table.process(pkt(1, C, 7, S, 8, proto=17))  # 古い時刻の遅れたパケット: 時計は戻らない
    table.on_packets([], [])  # パケットの無い呼び出しでも、sweep の判断は時計(40 秒)で行われる
    assert [r.client_port for r in ex.records] == [1]
    table2 = FlowTable([ex2 := ListExporter()])
    table2.process(pkt(0, C, 1, S, 2, proto=17))
    table2.process(pkt(40, C, 5, S, 6, proto=17))
    table2.tick(1 * NS)  # 古い tick も同様(戻すと、期限切れを見逃す)
    assert [r.client_port for r in ex2.records] == [1]


def test_when_full_with_both_kinds_the_oldest_established_flow_is_evicted_first() -> None:
    cfg = FlowConfig(max_flows=3, max_unanswered=2)
    table = FlowTable([ex := ListExporter()], cfg)
    for i in range(2):
        for p in handshake(i, sport=3000 + i):
            table.process(p)
    table.process(pkt(5, C, 9, S, 9, proto=17))  # 応答の無いフローが 1 つ(上限 2 には達していない)
    table.process(pkt(6, C, 10, S, 10, proto=17))  # 全体が満杯 → 追い出されるのは、応答の無いフローではなく、確立済みで最も古い方
    assert [r.client_port for r in ex.records] == [3000] and ex.records[0].answered


def test_a_server_side_ack_does_not_complete_the_handshake() -> None:
    assert states_after([c2s(0, SYN, seq=1), s2c(0.1, SYN | ACK, seq=5, ack=2), s2c(0.2, ACK)])[-1] is TcpState.SYN_RECEIVED


def test_later_tcp_fragments_do_not_drive_the_state_machine() -> None:
    later = pkt(0, C, 0, S, 0, proto=6, pflags=F_FRAGMENT | F_LATER_FRAGMENT, payload=500, payload_off=34)
    _, ex = run([later])
    r = only(ex)
    assert r.tcp_state is TcpState.NONE and not r.midstream and r.client_port == 0


def test_sweeps_run_about_once_per_sweep_interval_of_packet_time() -> None:
    seen: list[int] = []

    class Spy:
        def on_flow(self, record) -> None:
            seen.append(table._now)

        def close(self) -> None:
            pass

    table = FlowTable([Spy()], FlowConfig(sweep_interval_s=1.0))
    table.process(pkt(0, C, 1, S, 2, proto=17))  # 30 秒で期限
    for i in range(1, 80):
        table.on_packets([None], [pkt(0, C, 9, S, 9, proto=17, ts_ns=round(i * 0.7 * NS))])  # type: ignore[list-item]
    assert seen and seen[0] <= 31 * NS  # 期限(30 秒)の後、遅くとも次の sweep(1.4 秒おき)で出る
