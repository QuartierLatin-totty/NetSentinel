"""TrafficStats: 時間バケット・ロールアップ・保存則を、実装と独立なオラクルで確かめる。"""

from __future__ import annotations

import ipaddress
import random
from collections import Counter, defaultdict

import pytest

from netsentinel.core.models import Counters, Direction, PacketSummary
from netsentinel.core.models.packet import (
    F_FRAGMENT,
    F_INTERNAL_ERROR,
    F_MALFORMED,
    F_TRUNCATED,
    F_UNKNOWN_L3,
    PROTO_ICMP,
    PROTO_ICMPV6,
    PROTO_TCP,
    PROTO_UDP,
)
from netsentinel.stats import StatsConfig, TrafficStats

NS = 1_000_000_000
IN, OUT, OTHER = Direction.IN, Direction.OUT, Direction.OTHER


def addr(text: str) -> bytes:
    return ipaddress.ip_address(text).packed


def ps(t: float, *, d: Direction = OUT, wire: int = 100, proto: int = PROTO_TCP, ipv: int = 4, src: str = "10.0.0.1",
       dst: str = "10.0.0.2", flags: int = 0, ifindex: int = 1, ts_ns: int | None = None) -> PacketSummary:
    s, dd = (addr(src), addr(dst)) if ipv else (b"", b"")
    return PacketSummary(ts_ns if ts_ns is not None else round(t * NS), d, ifindex, wire, wire, ip_version=ipv, src=s, dst=dd,
                         proto=proto if ipv else 0, flags=flags)


def feed(ts: TrafficStats, packets: list[PacketSummary], batch: int = 64) -> None:
    for i in range(0, len(packets), batch):
        ts.on_packets((), packets[i:i + batch])


# ---- オラクル: 実装を見ずに、定義から数える ----
def oracle_class(p: PacketSummary) -> str:
    if p.ip_version == 0:
        return "non_ip"
    if p.proto == PROTO_TCP:
        return "tcp"
    if p.proto == PROTO_UDP:
        return "udp"
    if p.proto in (PROTO_ICMP, PROTO_ICMPV6):
        return "icmp"
    return "other_ip"


def oracle_counters(packets: list[PacketSummary]) -> Counters:
    c: Counter[str] = Counter()
    for p in packets:
        d = {IN: "in", OUT: "out", OTHER: "other"}[p.direction]
        c[f"packets_{d}"] += 1
        c[f"bytes_{d}"] += p.wire_len
        k = oracle_class(p)
        c[f"{k}_packets"] += 1
        c[f"{k}_bytes"] += p.wire_len
        if p.flags & (F_TRUNCATED | F_MALFORMED | F_FRAGMENT):
            c["anomalous_packets"] += 1
    return Counters(**c)


def test_counters_layout_matches_the_hot_path_slots() -> None:
    f = Counters._fields
    assert f[0:3] == ("packets_in", "packets_out", "packets_other") and f[3:6] == ("bytes_in", "bytes_out", "bytes_other")
    assert f[6:11] == ("tcp_packets", "udp_packets", "icmp_packets", "other_ip_packets", "non_ip_packets")
    assert f[11:16] == ("tcp_bytes", "udp_bytes", "icmp_bytes", "other_ip_bytes", "non_ip_bytes") and f[16] == "anomalous_packets"
    assert len(f) == 17


def test_counters_plus_and_properties() -> None:
    a, b = Counters(packets_in=1, bytes_in=10, packets_out=2, bytes_out=20), Counters(packets_other=3, bytes_other=30)
    s = a.plus(b)
    assert s.packets == 6 and s.bytes == 60 and s.packets_in == 1 and s.bytes_other == 30


def test_empty_snapshot() -> None:
    snap = TrafficStats().snapshot()
    assert snap.totals == Counters() and snap.packets_seen == 0
    assert snap.seconds == () and snap.minutes == ()  # 時計がまだ 0: 終わった秒は無い
    assert snap.top_sources == () and snap.late_dropped == 0 and snap.now_ns == 0


def test_every_counter_classifies_each_packet_kind() -> None:
    ts = TrafficStats()
    pk = [ps(1, d=IN, wire=100), ps(1, d=OUT, wire=200, proto=PROTO_UDP), ps(1, d=OTHER, wire=300, proto=PROTO_ICMP),
          ps(1, d=OUT, wire=400, proto=PROTO_ICMPV6, ipv=6, src="fe80::1", dst="ff02::1"), ps(1, d=IN, wire=500, proto=47),
          ps(1, d=OUT, wire=60, ipv=0), ps(1, wire=70, flags=F_TRUNCATED), ps(1, wire=80, flags=F_FRAGMENT),
          ps(1, wire=90, flags=F_MALFORMED), ps(1, wire=95, flags=F_UNKNOWN_L3), ps(1, wire=99, flags=F_INTERNAL_ERROR)]
    feed(ts, pk)
    t = ts.totals()
    assert t == oracle_counters(pk)
    assert (t.tcp_packets, t.udp_packets, t.icmp_packets, t.other_ip_packets, t.non_ip_packets) == (6, 1, 2, 1, 1)
    assert t.anomalous_packets == 3  # 切れ・不正・フラグメント。UNKNOWN_L3 / INTERNAL_ERROR は別の指標なので含めない
    assert t.packets_in == 2 and t.packets_other == 1 and t.packets_out == 8


@pytest.mark.parametrize("seed", range(6))
def test_per_second_points_equal_oracle_and_totals_conserve(seed: int) -> None:
    rng = random.Random(seed)
    packets = []
    t = 1_700_000_000.0
    for _ in range(4000):
        t += rng.random() * 0.05
        packets.append(ps(t, d=rng.choice((IN, OUT, OTHER)), wire=rng.randrange(40, 1500),
                          proto=rng.choice((PROTO_TCP, PROTO_UDP, PROTO_ICMP, 47)), ipv=rng.choice((4, 4, 4, 0)),
                          flags=rng.choice((0, 0, 0, F_TRUNCATED, F_FRAGMENT))))
    ts = TrafficStats()
    feed(ts, packets, batch=rng.choice((1, 7, 64, 500)))
    ts.tick(int((t + 5) * NS))  # 最後の秒を「終わった」ことにする
    per_sec: dict[int, list[PacketSummary]] = defaultdict(list)
    for p in packets:
        per_sec[p.ts_ns // NS].append(p)
    snap = ts.snapshot(seconds=300, minutes=10)
    pts = {p.start_ns // NS: p.counters for p in snap.seconds}
    for sec, group in per_sec.items():
        assert pts[sec] == oracle_counters(group), sec
    for sec, c in pts.items():
        if sec not in per_sec:
            assert c == Counters()  # 空の秒は 0 で埋まる(グラフに穴が空かない)
    assert snap.totals == oracle_counters(packets)
    assert snap.packets_seen == len(packets) == snap.totals.packets + snap.late_dropped + snap.ignored_loopback_dup
    # 分バケット = 秒バケットの合計
    per_min: dict[int, list[PacketSummary]] = defaultdict(list)
    for p in packets:
        per_min[p.ts_ns // NS // 60].append(p)
    for pt in snap.minutes:
        assert pt.counters == oracle_counters(per_min.get(pt.start_ns // NS // 60, []))
        assert pt.width_s == 60


@pytest.mark.parametrize("seed", range(4))
def test_rollup_keeps_totals_and_minute_sums_exact_with_tiny_second_ring(seed: int) -> None:
    rng = random.Random(100 + seed)
    cfg = StatsConfig(keep_seconds=5, keep_minutes=10_000)
    ts = TrafficStats(cfg)
    packets = []
    t = 1_700_000_000.0
    for _ in range(3000):
        t += rng.random() * 0.4  # 約 10 分ぶん
        packets.append(ps(t, wire=rng.randrange(40, 1500), d=rng.choice((IN, OUT))))
        if rng.random() < 0.1:  # ときどき、少し(数秒)古い時刻のパケットも混ぜる(複数インターフェースの揺れ)
            packets.append(ps(t - rng.random() * 3, wire=rng.randrange(40, 1500), d=rng.choice((IN, OUT))))
    feed(ts, packets, batch=32)
    assert len(ts._secs) <= 5  # noqa: SLF001  メモリは頭打ち
    ts.tick(int((t + 120) * NS))
    snap = ts.snapshot(seconds=0, minutes=100)
    assert snap.totals == oracle_counters(packets) and snap.late_dropped == 0
    per_min: dict[int, list[PacketSummary]] = defaultdict(list)
    for p in packets:
        per_min[p.ts_ns // NS // 60].append(p)
    assert sum(pt.counters.packets for pt in snap.minutes) == len(packets)
    for pt in snap.minutes:
        assert pt.counters == oracle_counters(per_min.get(pt.start_ns // NS // 60, []))


def test_packets_older_than_second_ring_go_to_their_minute_bucket() -> None:
    ts = TrafficStats(StatsConfig(keep_seconds=10, keep_minutes=100))
    base = 6000  # 分の境界
    feed(ts, [ps(base + 1000)])             # 新しい時刻
    feed(ts, [ps(base + 5, wire=777)])      # 1 秒バケットでは持てないほど古い(1000 秒前)が、分バケットは残っている
    snap = ts.snapshot(seconds=0, minutes=100)
    assert snap.late_dropped == 0 and snap.totals.packets == 2 and snap.totals.bytes == 877
    minute = {p.start_ns // NS: p.counters for p in snap.minutes}
    assert minute[base].bytes == 777


def test_packets_older_than_minute_ring_are_counted_as_late_and_conserved() -> None:
    ts = TrafficStats(StatsConfig(keep_seconds=10, keep_minutes=3))
    feed(ts, [ps(10_000)])
    feed(ts, [ps(100), ps(101)])  # 3 分より前
    snap = ts.snapshot(seconds=0, minutes=0)
    assert snap.late_dropped == 2 and snap.totals.packets == 1
    assert snap.packets_seen == 3 == snap.totals.packets + snap.late_dropped + snap.ignored_loopback_dup


def test_old_minute_buckets_are_dropped_but_totals_remain_exact() -> None:
    ts = TrafficStats(StatsConfig(keep_seconds=5, keep_minutes=2))
    pk = [ps(60 * m + 1, wire=100 + m) for m in range(10)]
    feed(ts, pk)
    ts.tick(60 * 10 * NS + 1)
    assert sorted(ts._mins) == [9]  # noqa: SLF001  いまの 10 分目は 1 秒バケット側にあり、1 分バケットは 9 分目だけ(keep_minutes=2 は、いまの分を含む)
    assert ts.totals() == oracle_counters(pk)  # 捨てた分も合計には入っている(expired)


def test_late_packet_inside_second_ring_updates_its_own_second() -> None:
    ts = TrafficStats()
    feed(ts, [ps(100.5), ps(103.5), ps(101.5, wire=321)])  # 3 つ目は 2 秒遅れ
    ts.tick(110 * NS)
    sec = {p.start_ns // NS: p.counters for p in ts.snapshot(seconds=20, minutes=0).seconds}
    assert sec[101].bytes == 321 and sec[100].packets == 1 and sec[103].packets == 1


def test_snapshot_series_contains_only_finished_seconds_and_follows_tick() -> None:
    ts = TrafficStats()
    feed(ts, [ps(100.2), ps(100.9), ps(101.1)])
    snap = ts.snapshot(seconds=3, minutes=0)
    assert [p.start_ns // NS for p in snap.seconds] == [98, 99, 100]  # いまの 101 秒(途中)は含めない
    assert snap.seconds[-1].counters.packets == 2 and snap.seconds[0].counters == Counters()
    ts.tick(103 * NS)  # パケットが来ないまま時間が進む → 101 秒も終わり、そのあとは 0
    snap = ts.snapshot(seconds=3, minutes=0)
    assert [p.start_ns // NS for p in snap.seconds] == [100, 101, 102]
    assert [p.counters.packets for p in snap.seconds] == [2, 1, 0] and snap.now_ns == 103 * NS
    ts.tick(50 * NS)  # 巻き戻しはしない
    assert ts.snapshot(seconds=1, minutes=0).now_ns == 103 * NS


def test_pps_and_bps_of_points() -> None:
    ts = TrafficStats()
    feed(ts, [ps(10.1, wire=1000), ps(10.2, wire=500)])
    ts.tick(12 * NS)
    p = [p for p in ts.snapshot(seconds=2, minutes=0).seconds if p.start_ns // NS == 10][0]
    assert p.pps == 2 and p.bps == 12000
    m = ts.snapshot(seconds=0, minutes=1).minutes
    assert all(x.width_s == 60 for x in m)


def test_big_time_jump_prunes_in_one_step() -> None:
    ts = TrafficStats(StatsConfig(keep_seconds=10, keep_minutes=5))
    feed(ts, [ps(t) for t in range(0, 200)])
    feed(ts, [ps(10**9)])  # 約 31 年後
    assert len(ts._secs) == 1 and len(ts._mins) <= 5  # noqa: SLF001
    assert ts.totals().packets == 201 - 0  # 古い分は expired に入り、合計は保たれる


def test_loopback_in_copies_are_not_double_counted() -> None:
    ts = TrafficStats(StatsConfig(loopback_ifindexes=frozenset({1})))
    pk = [ps(1, d=OUT, ifindex=1), ps(1, d=IN, ifindex=1), ps(1, d=IN, ifindex=2), ps(1, d=OUT, ifindex=2)]
    feed(ts, pk)
    snap = ts.snapshot()
    assert snap.totals.packets == 3 and snap.ignored_loopback_dup == 1 and snap.packets_seen == 4
    assert snap.totals.packets_in == 1  # ifindex=2 の IN だけ


def test_top_hosts_by_bytes_match_oracle_and_ignore_non_ip() -> None:
    ts = TrafficStats()
    rng = random.Random(5)
    hosts = [f"10.0.{i // 200}.{i % 200 + 1}" for i in range(50)]
    send: Counter[str] = Counter()
    recv: Counter[str] = Counter()
    pk = []
    for i in range(3000):
        a, b = rng.sample(hosts, 2)
        w = rng.randrange(40, 1500)
        pk.append(ps(1 + i / 3000, src=a, dst=b, wire=w))
        send[a] += w
        recv[b] += w
    pk.append(ps(1.5, ipv=0, wire=999999))  # ARP など: ホストの集計に入れない
    feed(ts, pk)
    snap = ts.snapshot(top_n=5)
    expect_src = sorted(send.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    assert len({v for _, v in sorted(send.items(), key=lambda kv: -kv[1])[:6]}) == 6  # 境界に同数が無い(乱数のシードで固定)
    assert {e.key: e.count for e in snap.top_sources} == dict(expect_src)
    assert [e.count for e in snap.top_sources] == sorted((v for _, v in expect_src), reverse=True)
    assert {e.key: e.count for e in snap.top_destinations} == dict(sorted(recv.items(), key=lambda kv: -kv[1])[:5])
    assert snap.top_window_s == 60 and all(e.error == 0 for e in snap.top_sources)


def test_ipv6_hosts_are_printed_in_text_form() -> None:
    ts = TrafficStats()
    feed(ts, [ps(1, ipv=6, src="2001:db8::1", dst="2001:db8::2", wire=100)])
    assert ts.snapshot().top_sources[0].key == "2001:db8::1"


def test_host_flood_keeps_memory_bounded_and_reports_error_bars() -> None:
    cfg = StatsConfig(top_capacity=32)
    ts = TrafficStats(cfg)
    rng = random.Random(9)
    for i in range(20_000):  # 送信元を偽装した flood: 毎回違う 32 ビットの送信元
        ts.on_packets((), [ps(1 + i / 20_000, src=str(ipaddress.ip_address(rng.getrandbits(32))), dst="10.0.0.2", wire=60)])
    ts.on_packets((), [ps(1.9, src="192.0.2.1", dst="10.0.0.2", wire=60_000_000)])  # 本物の大量送信者は、flood の中でも先頭に残る
    snap = ts.snapshot(top_n=3)
    assert snap.top_sources[0].key == "192.0.2.1"
    assert all(len(c) <= 2 * 32 + 1 for _, c in ts._src._ring)  # noqa: SLF001
    flooded = [e for e in snap.top_sources[1:] if e.error]
    assert flooded  # 刈り込みが起きた後に現れたキーは「最大でこの値」(error 付き)
    assert snap.top_destinations[0].key == "10.0.0.2" and snap.top_destinations[0].error == 0  # 1 種類だけの宛先は正確


def test_top_window_slides_with_packet_time() -> None:
    ts = TrafficStats(StatsConfig(top_bucket_s=10, top_buckets=3))
    feed(ts, [ps(5, src="10.9.9.9", wire=1000)])
    assert ts.snapshot().top_sources[0].key == "10.9.9.9"
    feed(ts, [ps(100, src="10.1.1.1", wire=10)])  # 窓(30 秒)を過ぎたので、古いホストは消える
    assert [e.key for e in ts.snapshot().top_sources] == ["10.1.1.1"]
    ts.tick(500 * NS)  # パケットが来なくても、時間だけで消える
    assert ts.snapshot().top_sources == ()


def test_snapshot_to_dict_is_json_serializable_and_complete() -> None:
    import json

    ts = TrafficStats()
    feed(ts, [ps(1, wire=100), ps(2, wire=200, d=IN)])
    ts.tick(5 * NS)
    d = ts.snapshot(seconds=3, minutes=1).to_dict()
    json.dumps(d)
    assert d["totals"]["packets_out"] == 1 and d["packets_seen"] == 2 and len(d["seconds"]) == 3
    assert set(d) >= {"now_ns", "late_dropped", "ignored_loopback_dup", "top_sources", "top_destinations", "dns", "minutes"}


@pytest.mark.parametrize("name", ["keep_seconds", "keep_minutes", "top_capacity", "top_bucket_s", "top_buckets"])
def test_config_validation(name: str) -> None:
    with pytest.raises(ValueError):
        StatsConfig(**{name: 0})
    assert StatsConfig().top_window_s == 60


def test_second_ring_boundary_is_exact() -> None:
    ts = TrafficStats(StatsConfig(keep_seconds=10, keep_minutes=1000))
    feed(ts, [ps(1000)])
    feed(ts, [ps(991, wire=111)])   # 1000 - 10 = 990 までが「持たない」側。991 は 1 秒バケットに入る
    feed(ts, [ps(990, wire=222)])   # ちょうど境界: 1 秒バケットには入れず、分バケットへ
    assert 991 in ts._secs and 990 not in ts._secs  # noqa: SLF001
    assert ts.totals().bytes == 100 + 111 + 222 and ts.snapshot().late_dropped == 0


def test_minute_ring_boundary_is_exact() -> None:
    ts = TrafficStats(StatsConfig(keep_seconds=10, keep_minutes=3))
    newest = 166 * 60 + 5            # 166 分目
    feed(ts, [ps(newest)])
    feed(ts, [ps(164 * 60 + 1)])      # 166 - 3 + 1 = 164 分目までは残っている(いまの分を含めて 3 本)
    feed(ts, [ps(163 * 60 + 59)])     # 163 分目は保持の外: late
    snap = ts.snapshot(seconds=0, minutes=0)
    assert snap.late_dropped == 1 and snap.totals.packets == 2 and snap.packets_seen == 3


def test_old_anomalous_packets_are_counted_in_the_minute_bucket() -> None:
    ts = TrafficStats(StatsConfig(keep_seconds=10, keep_minutes=100))
    feed(ts, [ps(6000)])
    feed(ts, [ps(5000, flags=F_TRUNCATED), ps(5000, flags=F_FRAGMENT), ps(5000)])  # 1 秒バケットでは持てないほど古い
    assert ts.totals().anomalous_packets == 2 and ts.totals().packets == 4
