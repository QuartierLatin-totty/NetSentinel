"""実カーネル(lo)を通った TCP 接続が、1 つのフローとして正しく数えられること(CAP_NET_RAW が必要)。

lo では 1 つのパケットが OUT と IN の 2 回見える。loopback_ifindexes の指定でそれを 1 回にできること、
指定しないと正確に 2 倍になることも確かめる。
"""

from __future__ import annotations

import pytest
from capture_env import requires_capture
from test_analysis_kernel import tcp_session

from netsentinel.analysis import AnalysisSink
from netsentinel.core.models import EndReason, FrameBatch, TcpState
from netsentinel.flow import FlowConfig, FlowTable, ListExporter

pytestmark = requires_capture

TOTAL = 200_000


@pytest.fixture(scope="module")
def frames():
    cport, sport, frames = tcp_session(total=TOTAL, snaplen=128)
    assert frames
    return cport, sport, frames


def flows_from(frames, config: FlowConfig):
    ex = ListExporter()
    table = FlowTable([ex], config)
    sink = AnalysisSink([table])
    for i in range(0, len(frames), 50):
        sink.handle(FrameBatch(i, 0, 0, tuple(frames[i:i + 50])))
    return table, ex, sink


def test_one_tcp_connection_is_one_flow_with_exact_byte_counts(frames) -> None:
    cport, sport, fr = frames
    ifindexes = frozenset(f.ifindex for f in fr)
    table, ex, sink = flows_from(fr, FlowConfig(loopback_ifindexes=ifindexes))
    (r,) = table.snapshot()
    assert (r.client_ip, r.client_port, r.server_ip, r.server_port) == ("127.0.0.1", cport, "127.0.0.1", sport)
    assert r.tcp_state is TcpState.CLOSED and r.answered and not r.midstream
    assert (r.c2s_payload, r.s2c_payload) == (TOTAL, 2)  # snaplen 128 でも、送ったバイト数に一致する
    assert (r.syn_count, r.fin_count, r.rst_count, r.anomalous_packets) == (1, 2, 0, 0)
    assert table.stats().ignored_loopback_dup == r.packets  # IN の複製が、OUT と同数だけ捨てられた
    table.tick(r.end_ns + 11 * 10**9)  # 余韻が過ぎる
    assert [x.end_reason for x in ex.records] == [EndReason.CLOSED]
    sink.close()


def test_without_the_loopback_setting_everything_is_counted_exactly_twice(frames) -> None:
    cport, _, fr = frames
    ifindexes = frozenset(f.ifindex for f in fr)
    once, _, _ = flows_from(fr, FlowConfig(loopback_ifindexes=ifindexes))
    twice, _, _ = flows_from(fr, FlowConfig())
    a, b = once.snapshot()[0], twice.snapshot()[0]
    assert (b.c2s_payload, b.s2c_payload) == (2 * a.c2s_payload, 2 * a.s2c_payload)
    assert (b.c2s_packets, b.s2c_packets, b.c2s_bytes) == (2 * a.c2s_packets, 2 * a.s2c_packets, 2 * a.c2s_bytes)
    # 2 回数えても、client / server の判定と状態遷移は変わらない(再送の SYN は同じ ISN なので再起動にならない)
    assert (b.client_port, b.tcp_state, b.syn_count) == (cport, TcpState.CLOSED, 2)
    assert twice.stats().restarted == 0
