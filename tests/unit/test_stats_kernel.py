"""実カーネル(lo)で捕まえたフレームを、統計とフローの 2 つの独立した集計に通し、互いに一致することを確かめる(CAP_NET_RAW が必要)。

統計(TrafficStats)はパケットとバイトを時間で、フロー(FlowTable)は 5-tuple で数える。同じ入力なので、合計は必ず一致する。
lo では 1 つのパケットが OUT と IN の 2 回見えるので、loopback の指定で 1 回に、指定しなければ正確に 2 倍になる。
"""

from __future__ import annotations

import pytest
from capture_env import requires_capture
from test_analysis_kernel import tcp_session

from netsentinel.analysis import AnalysisSink
from netsentinel.cli.live import LiveMonitor
from netsentinel.core.models import FrameBatch

pytestmark = requires_capture


@pytest.fixture(scope="module")
def session():
    cport, sport, frames = tcp_session(total=300_000, snaplen=128)
    assert frames
    return cport, sport, frames


def run(frames, loopback: frozenset[int]) -> LiveMonitor:
    m = LiveMonitor("lo", loopback_ifindexes=loopback, wall_clock=False)
    sink = AnalysisSink(m.consumers)
    for i in range(0, len(frames), 40):
        sink.handle(FrameBatch(i, 0, 0, tuple(frames[i:i + 40])))
    assert sink.stats().consumer_errors == {} and sink.stats().internal_errors == 0
    return m


def test_traffic_and_flow_totals_agree_on_real_loopback_traffic(session) -> None:
    cport, sport, frames = session
    lo = frozenset(f.ifindex for f in frames)
    m = run(frames, lo)
    v = m.view()
    recs = m.flow.snapshot()
    assert len(recs) == 1 and recs[0].client_port == cport and recs[0].server_port == sport
    t = v.stats.totals
    assert t.packets == recs[0].packets == v.flow_stats.packets  # 独立した 2 つの集計が同じ
    assert t.bytes == recs[0].bytes
    assert t.tcp_packets == t.packets and t.udp_packets == t.icmp_packets == t.non_ip_packets == 0
    assert v.stats.ignored_loopback_dup == len(frames) - t.packets and t.packets * 2 == len(frames)
    assert t.bytes >= 300_000 + 2  # 送ったデータ(と応答)より小さくなることはない(ヘッダ分だけ大きい)
    assert {e.key for e in v.stats.top_sources} == {"127.0.0.1"} and v.stats.top_sources[0].count == t.bytes
    assert v.health.level.name == "OK"


def test_without_loopback_setting_everything_is_counted_exactly_twice(session) -> None:
    _, _, frames = session
    lo = frozenset(f.ifindex for f in frames)
    once = run(frames, lo).view().stats.totals
    twice = run(frames, frozenset()).view().stats.totals
    assert twice.packets == 2 * once.packets and twice.bytes == 2 * once.bytes
    assert twice.packets_in == twice.packets_out == once.packets  # 向きの内訳も、IN と OUT が半分ずつ
