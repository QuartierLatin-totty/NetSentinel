"""「初めて」の記録と基準線(Step 18): 記録の上限・忘却・保存、基準線の統計、検知器、既存アラートへの根拠付け、再起動をまたぐ継続。"""

from __future__ import annotations

from dataclasses import replace

import pytest
from detect_builders import NS, Sink, a, engine_with, flow
from storage_helpers import make_repo

from netsentinel.core.models import Alert, Confidence, DnsEvent, HostHourRow, SeenRow, Severity
from netsentinel.detect import BaselineConfig, DetectConfig, DetectionEngine, HistoryConfig
from netsentinel.detect.baseline import BaselineDetector
from netsentinel.detect.history import HostHistory, HourlyBaseline, SeenStore, mad, median, registered_name, threshold
from netsentinel.detect.netset import PRIVATE_NETWORKS, parse_set

HOUR = 3600
H0 = 1_700_000_000 // HOUR * HOUR  # 時の境目に揃えた基準時刻(秒)


def hist(*, learning_hours: float = 0.0, baseline: BaselineConfig | None = None, **hk) -> HostHistory:
    return HostHistory(HistoryConfig(learning_hours=learning_hours, **hk), baseline or BaselineConfig(), parse_set(PRIVATE_NETWORKS))


# ---------------------------------------------------------------- SeenStore
def test_seen_store_reports_first_time_once_and_remembers_first_and_last() -> None:
    s = SeenStore(100, 100)
    assert s.note("10.0.0.5", "peer", "1.1.1.1", 100 * NS) is True
    assert s.note("10.0.0.5", "peer", "1.1.1.1", 200 * NS) is False
    assert s.get("10.0.0.5", "peer", "1.1.1.1") == (100 * NS, 200 * NS)
    assert s.get("10.0.0.5", "peer", "2.2.2.2") is None and s.get("10.0.0.6", "peer", "1.1.1.1") is None  # ホストごと
    s.note("10.0.0.5", "peer", "1.1.1.1", 50 * NS)  # 古い時刻は last を戻さない
    assert s.get("10.0.0.5", "peer", "1.1.1.1") == (100 * NS, 200 * NS)


def test_seen_store_forgets_the_least_recently_seen_when_full() -> None:
    s = SeenStore(3, 100)
    for i, v in enumerate("abc"):
        s.note("h", "peer", v, i * NS)
    s.note("h", "peer", "a", 10 * NS)  # a を見直す → 次に忘れられるのは b
    s.note("h", "peer", "d", 11 * NS)
    assert len(s) == 3 and s.get("h", "peer", "b") is None and s.get("h", "peer", "a") is not None and s.evicted == 1
    assert s.count_host("h") == 3  # 忘れた分は、ホストの数からも引く


def test_seen_store_per_host_cap_refuses_new_entries_without_claiming_novelty() -> None:
    s = SeenStore(1000, 5)
    assert [s.note("h", "name", f"n{i}.com", NS) for i in range(8)] == [True] * 5 + [False] * 3
    assert s.refused == 3 and s.saturated("h") and not s.saturated("other")
    assert s.note("other", "name", "n0.com", NS) is True  # 他のホストは影響を受けない
    assert len(s) == 6


def test_attacker_cannot_grow_the_store_past_its_limit() -> None:
    s = SeenStore(500, 200)
    for i in range(5000):
        s.note(f"10.0.{i % 40}.1", "name", f"x{i}.example", i * NS)
    assert len(s) <= 500 and len(s._dirty) <= 500  # noqa: SLF001


def test_dirty_rows_are_taken_once_and_refreshed_only_after_an_hour() -> None:
    s = SeenStore(100, 100)
    s.note("h", "peer", "p", 1000 * NS)
    rows = s.take_dirty()
    assert rows == [SeenRow("h", "peer", "p", 1000 * NS, 1000 * NS)] and s.take_dirty() == []
    s.note("h", "peer", "p", 1100 * NS)  # 保存済みから 1 時間未満 → 書き直さない
    assert s.take_dirty() == []
    s.note("h", "peer", "p", (1000 + HOUR) * NS)
    assert s.take_dirty() == [SeenRow("h", "peer", "p", 1000 * NS, (1000 + HOUR) * NS)]


def test_take_dirty_respects_the_limit() -> None:
    s = SeenStore(100, 100)
    for i in range(10):
        s.note("h", "peer", str(i), i * NS)
    assert len(s.take_dirty(4)) == 4 and s.pending() == 6


def test_load_keeps_newest_when_over_the_limit_and_does_not_rewrite_what_it_loaded() -> None:
    rows = [SeenRow("h", "peer", str(i), i * NS, (100 - i) * NS) for i in range(10)]  # last_ns が新しい順(0 が最新)
    s = SeenStore(4, 100)
    s.load(rows)
    assert len(s) == 4 and all(s.get("h", "peer", str(i)) is not None for i in range(4)) and s.get("h", "peer", "9") is None
    assert s.take_dirty() == []  # 保存済みとして読んだ
    s.note("h", "peer", "0", 100 * NS)  # 読んだ記録を見直しても、すぐには書き戻さない
    assert s.take_dirty() == []


def test_load_tracks_hosts_and_evicting_a_host_record_forgets_it() -> None:
    s = SeenStore(2, 100)
    s.load([SeenRow("h", "host", "", 5 * NS, 9 * NS), SeenRow("g", "host", "", 1 * NS, 8 * NS)])
    assert s.hosts == {"h": 5, "g": 1}
    s.note("h", "peer", "p", 20 * NS)  # 上限(2)を超える → 最後に見た時刻が最も古い g の記録を忘れる
    assert s.hosts == {"h": 5}


# ---------------------------------------------------------------- 名前の単位
@pytest.mark.parametrize(("qname", "want"), [
    ("www.Example.COM.", "example.com"), ("a.b.c.example.org", "example.org"), ("example.com", "example.com"),
    ("x.example.co.jp", "example.co.jp"), ("example.co.jp", "example.co.jp"), ("foo.com.au", "foo.com.au"),
    ("localhost", ""), ("", ""), ("1.2.3.4", ""), ("a" * 300 + ".com", ""),
])
def test_registered_name(qname: str, want: str) -> None:
    assert registered_name(qname) == want


# ---------------------------------------------------------------- 統計の式
def test_median_mad_and_threshold() -> None:
    assert median([]) == 0.0 and median([5]) == 5 and median([1, 3, 2]) == 2 and median([1, 2, 3, 4]) == 2.5
    assert mad([1, 2, 3, 4, 100]) == 1.0  # 外れ値 100 に引きずられない
    assert mad([7, 7, 7]) == 0.0
    # max(中央値 + k × 1.4826 × MAD, 中央値 × 倍率, 下限)
    assert threshold(10, 2, 6, 3, 5) == max(10 + 6 * 1.4826 * 2, 30, 5)
    assert threshold(0, 0, 6, 3, 100) == 100  # 普段が 0 でも、下限より小さい量では超えない
    assert threshold(100, 0, 6, 3, 1) == 300  # ばらつきが 0 でも、倍率がある


# ---------------------------------------------------------------- 1 時間の要約
def bcfg(**kw) -> BaselineConfig:
    return BaselineConfig(**{"min_samples": 3, "min_bytes_out": 1000, "min_peers": 5, **kw})


def fill(b: HourlyBaseline, host: str, hours: list[tuple[int, list[bytes]]]) -> None:
    for i, (out, peers) in enumerate(hours):
        t = (H0 + i * HOUR) * NS + NS
        b.add(host, t, out, peers[0] if peers else None)
        for p in peers[1:]:
            b.add(host, t, 0, p)


def test_hour_rolls_into_history_and_limits_need_min_samples() -> None:
    b = HourlyBaseline(bcfg())
    fill(b, "h", [(1000, [b"a"]), (2000, [b"a", b"b"]), (3000, [b"a"])])
    assert b.limits("h", (H0 + 10 * HOUR) * NS) is None  # 完了した時間は 2 つ(いまの時間は数えない)
    b.add("h", (H0 + 3 * HOUR) * NS, 10, None)
    lim = b.limits("h", (H0 + 3 * HOUR) * NS)
    assert lim is not None and lim.samples == 3 and lim.median_out == 2000 and lim.median_peers == 1


def test_current_hour_is_not_part_of_its_own_baseline() -> None:
    b = HourlyBaseline(bcfg())
    fill(b, "h", [(100, []), (100, []), (100, []), (10**9, [])])
    lim = b.limits("h", (H0 + 3 * HOUR) * NS)
    assert lim is not None and lim.median_out == 100 and b.current("h") == (10**9, 0)


def test_old_hours_fall_out_of_the_window() -> None:
    b = HourlyBaseline(bcfg(window_hours=4, min_samples=3))
    fill(b, "h", [(1, []), (1, []), (1, []), (1, []), (1, []), (1, [])])
    b.add("h", (H0 + 6 * HOUR) * NS, 0, None)
    d = b._hist["h"]  # noqa: SLF001
    assert len(d) == 4  # 上限(window_hours)を超えて覚えない
    assert b.limits("h", (H0 + 100 * HOUR) * NS) is None  # 時間が空きすぎて、窓の中に十分な時間が無い


def test_late_flows_count_in_the_current_hour_instead_of_reopening_the_past() -> None:
    b = HourlyBaseline(bcfg())
    b.add("h", (H0 + HOUR) * NS, 100, None)
    b.add("h", H0 * NS, 50, None)  # 1 時間前の時刻(順序の乱れ)
    assert b.current("h") == (150, 0) and "h" not in b._hist  # noqa: SLF001


def test_peer_counting_is_bounded_globally_and_released_when_the_hour_ends() -> None:
    b = HourlyBaseline(bcfg(max_peer_entries=10))
    for i in range(50):
        b.add("h1", (H0 + 1) * NS, 0, bytes([i]))
    assert b.current("h1")[1] == 10 and b.peers_capped == 40
    b.add("h1", (H0 + HOUR + 1) * NS, 0, b"x")  # 時間が替わると、数えていた分は解放される
    b.add("h2", (H0 + HOUR + 1) * NS, 0, b"y")
    assert b.current("h1")[1] == 1 and b.current("h2")[1] == 1


def test_baseline_host_limit() -> None:
    b = HourlyBaseline(bcfg(max_hosts=3))
    for i in range(10):
        b.add(f"h{i}", (H0 + 1) * NS, 1, None)
    assert b.hosts() == 3 and b.overflow_hosts == 7


def test_resume_the_hour_that_was_being_counted_before_a_restart() -> None:
    b = HourlyBaseline(bcfg())
    b.load([HostHourRow("h", H0 - HOUR, 5, 1), HostHourRow("h", H0, 700, 9)])
    b.add("h", (H0 + 5) * NS, 300, None)
    assert b.current("h") == (1000, 9)  # 再起動の前に数えた分(バイト 700・接続先 9)から続ける
    rows = b.take_dirty()
    assert rows == [HostHourRow("h", H0, 1000, 9)]  # 前の時間(H0 - 1h)は変わっていないので、書き直さない


def test_take_dirty_returns_finished_and_current_hours_once() -> None:
    b = HourlyBaseline(bcfg())
    b.add("h", (H0 + 1) * NS, 10, b"p")
    b.add("h", (H0 + HOUR + 1) * NS, 20, b"p")
    assert sorted(b.take_dirty()) == [HostHourRow("h", H0, 10, 1), HostHourRow("h", H0 + HOUR, 20, 1)] and b.take_dirty() == []


# ---------------------------------------------------------------- HostHistory(フロー・DNS の入口)
def test_outbound_answered_flow_records_host_peer_and_port() -> None:
    h = hist()
    h.on_flow(flow("10.0.0.5", "198.51.100.7", dport=443, start=10, end=20))
    assert h.seen.get("10.0.0.5", "host", "") == (10 * NS, 10 * NS)
    assert h.seen.get("10.0.0.5", "peer", "198.51.100.7") is not None and h.seen.get("10.0.0.5", "port", "443/tcp") is not None
    h.on_flow(flow("10.0.0.5", "198.51.100.8", dport=53, proto=17, start=30))
    assert h.seen.get("10.0.0.5", "port", "53/udp") is not None


def test_unanswered_inbound_lan_and_special_flows_do_not_record_peers() -> None:
    h = hist()
    h.on_flow(flow("10.0.0.5", "198.51.100.7", answered=False))  # 応答の無い接続(スキャンなど)
    assert h.seen.get("10.0.0.5", "peer", "198.51.100.7") is None and h.seen.get("10.0.0.5", "host", "") is not None
    h.on_flow(flow("198.51.100.9", "10.0.0.6"))  # 外から来た(内部がサーバ)
    assert h.seen.get("10.0.0.6", "peer", "198.51.100.9") is None
    assert h.on_flow(flow("10.0.0.5", "10.0.0.6")) is None  # LAN の中
    assert h.on_flow(flow("203.0.113.1", "198.51.100.1")) is None  # 外部どうし
    assert h.on_flow(flow("10.0.0.5", "224.0.0.251", proto=17)) is None and h.on_flow(flow("10.0.0.5", "255.255.255.255", proto=17)) is None
    assert h.on_flow(flow("10.0.0.5", "198.51.100.7", proto=1)) is None  # TCP / UDP 以外
    assert h.seen.get("10.0.0.5", "peer", "224.0.0.251") is None


def test_ipv6_and_mapped_addresses_use_the_same_text() -> None:
    h = hist()
    h.on_flow(flow("fd00::5", "2001:db8::7"))
    assert h.seen.get("fd00::5", "peer", "2001:db8::7") is not None


def test_flow_update_carries_the_current_hour_totals_and_counts_inbound_bytes_as_upload() -> None:
    h = hist()
    t = H0 + 10
    u = h.on_flow(flow("10.0.0.5", "198.51.100.7", start=t, end=t, c2s_bytes=500))
    assert (u.host, u.out, u.peers) == ("10.0.0.5", 500, 1)
    # 外から来た接続でも、内部(サーバ)から外部への送信(s2c)は、アップロードとして数える。接続先の数には入れない
    inbound = replace(flow("198.51.100.9", "10.0.0.5", start=t, end=t), s2c_bytes=7000)
    u = h.on_flow(inbound)
    assert (u.out, u.peers) == (7500, 1)


def test_dns_successful_answers_record_the_registered_name_for_internal_clients_only() -> None:
    h = hist()
    ans = lambda dst, name, rcode=0, resp=True: DnsEvent(5 * NS, a("10.0.0.1"), a(dst), 53, 4000, is_response=resp, rcode=rcode, qname=name, has_question=True)  # noqa: E731
    h.on_dns([ans("10.0.0.5", "www.Example.com"), ans("10.0.0.5", "dga1.evil.test", rcode=3), ans("10.0.0.5", "q.example.net", resp=False),
              ans("198.51.100.1", "x.example.org"), ans("10.0.0.5", "")])
    assert h.seen.get("10.0.0.5", "name", "example.com") is not None
    assert len(h.seen) == 1  # NXDOMAIN・問い合わせ・外部のホスト・名前なしは記録しない


def test_dns_queries_to_external_servers_record_the_server_and_start_the_dns_clock() -> None:
    h = hist(learning_hours=1.0)
    q = lambda src, dst, dport=53, **kw: DnsEvent(H0 * NS, a(src), a(dst), 4000, dport, has_question=True, qname="www.example.com", **kw)  # noqa: E731
    h.on_dns([q("10.0.0.5", "198.51.100.53"), q("10.0.0.5", "10.0.0.1"), q("10.0.0.5", "198.51.100.54", dport=5353),
              q("198.51.100.9", "198.51.100.53"), q("10.0.0.5", "127.0.0.1"), DnsEvent(H0 * NS, a("10.0.0.5"), a("198.51.100.55"), 4000, 53)])
    assert h.seen.get("10.0.0.5", "dnssrv", "198.51.100.53") is not None
    assert h.seen.get("10.0.0.5", "dns", "") is not None
    # 内部のサーバー・別のポート・外部から来たもの・特殊なアドレス・質問の無いものは、記録しない
    assert [k for k in ("198.51.100.54", "198.51.100.55", "10.0.0.1", "127.0.0.1") if h.seen.get("10.0.0.5", "dnssrv", k)] == []
    assert h.seen.get("198.51.100.9", "dnssrv", "198.51.100.53") is None


def test_dns_server_novelty_follows_the_dns_clock_not_the_flow_clock() -> None:
    h = hist(learning_hours=1.0)
    h.on_flow(flow("10.0.0.5", "198.51.100.7", start=H0, end=H0))
    later = (H0 + 2 * HOUR) * NS
    # フローで host を見ていても、DNS を見始めてからの学習が終わるまでは、判断しない(DB を上げた直後に「初めて」を乱発しない)
    assert h.dns_server_novelty("10.0.0.5", "198.51.100.53", later) == "learning"
    h.on_dns([DnsEvent(H0 * NS, a("10.0.0.5"), a("198.51.100.53"), 4000, 53, has_question=True, qname="x.example.com")])
    assert h.dns_server_novelty("10.0.0.5", "198.51.100.53", (H0 + 60) * NS) == "learning"
    assert h.dns_server_novelty("10.0.0.5", "198.51.100.53", later) == "known_server"
    assert h.dns_server_novelty("10.0.0.5", "203.0.113.9", later) == "new_server"
    assert h.kind_novelty("10.0.0.5", "dns", "dnssrv", "203.0.113.9", later) == "new"


def test_novelty_states_learning_known_new_and_unknown() -> None:
    h = hist(learning_hours=1.0, max_per_host=3)
    h.on_flow(flow("10.0.0.5", "198.51.100.7", start=H0, end=H0))
    assert h.peer_novelty("10.0.0.5", "198.51.100.99", (H0 + 60) * NS) == "learning"  # 学習中は判断しない
    assert h.peer_novelty("10.0.0.77", "198.51.100.99", (H0 + 2 * HOUR) * NS) == "learning"  # そのホストをまだ見ていない
    later = (H0 + HOUR + 1) * NS
    assert h.peer_novelty("10.0.0.5", "198.51.100.7", later) == "known_peer"
    assert h.peer_novelty("10.0.0.5", "198.51.100.99", later) == "unknown"  # host + peer + port で上限(3)に達している
    h2 = hist(learning_hours=1.0)
    h2.on_flow(flow("10.0.0.5", "198.51.100.7", start=H0, end=H0))
    assert h2.peer_novelty("10.0.0.5", "198.51.100.99", later) == "new_peer"


def test_learning_summary_counts_hosts_still_learning() -> None:
    h = hist(learning_hours=2.0)
    h.on_flow(flow("10.0.0.5", "198.51.100.7", start=H0, end=H0))
    h.on_flow(flow("10.0.0.6", "198.51.100.7", start=H0 + HOUR, end=H0 + HOUR))
    s = h.learning_summary((H0 + HOUR + 10) * NS)
    assert s == {"hosts": 2, "learning": 2, "learning_left_s": 2 * HOUR - 10}
    assert h.learning_summary((H0 + 2 * HOUR + 5) * NS)["learning"] == 1


# ---------------------------------------------------------------- 基準線の検知器
def baseline_engine(*, learning_hours: float = 1.0, **bk) -> tuple[DetectionEngine, Sink]:
    cfg = DetectConfig(history=HistoryConfig(learning_hours=learning_hours), baseline=bcfg(**bk))
    return engine_with(lambda emit, c: BaselineDetector(cfg.baseline, emit, c), cfg, history=True)


def feed_normal_days(eng: DetectionEngine, host: str = "10.0.0.5", hours: int = 14, out: int = 100, peers: int = 3) -> None:
    for i in range(hours):
        t = H0 + i * HOUR + 60
        for j in range(peers):
            eng.on_flow(flow(host, f"198.51.100.{j + 1}", start=t + j, end=t + j, c2s_bytes=out // peers + 1, flow_id=i * 10 + j))


def test_surge_in_upload_is_reported_with_the_hosts_own_baseline_as_evidence() -> None:
    eng, sink = baseline_engine()
    feed_normal_days(eng)
    assert sink.alerts == []  # 普段の通信では出ない
    t = H0 + 14 * HOUR + 30
    eng.on_flow(flow("10.0.0.5", "198.51.100.1", start=t, end=t, c2s_bytes=5_000_000, flow_id=999))
    (al,) = sink.alerts
    d = al.details
    assert (al.detector, al.kind, al.src) == ("baseline", "traffic_surge", "10.0.0.5")
    assert d["observed"] >= 5_000_000 and d["baseline"] <= 110 and d["threshold"] >= 1000 and d["window_s"] == 3600 and d["unit"] == "バイト"
    assert d["features"]["hours"] >= 3 and al.confidence == Confidence.HIGH and al.severity == Severity.HIGH


def test_alert_comes_during_the_hour_as_soon_as_the_threshold_is_crossed_not_at_its_end() -> None:
    eng, sink = baseline_engine(min_bytes_out=10_000)
    feed_normal_days(eng)
    t = H0 + 14 * HOUR
    for i in range(4):  # 3,000 バイトずつ: 3 本目まで(9,000)は下回り、4 本目(12,000)で超える
        eng.on_flow(flow("10.0.0.5", "198.51.100.1", start=t + i, end=t + i, c2s_bytes=3000, flow_id=900 + i))
        assert (len(sink.alerts) == 1) == (i == 3)


def test_below_the_floor_or_the_ratio_nothing_is_reported() -> None:
    eng, sink = baseline_engine(min_bytes_out=1_000_000, min_ratio=3.0)
    feed_normal_days(eng, out=100_000)  # 普段が 100 KB / 時間 → しきい値 max(…, 300 KB, 1 MB) = 1 MB
    t = H0 + 14 * HOUR
    eng.on_flow(flow("10.0.0.5", "198.51.100.1", start=t, end=t, c2s_bytes=900_000, flow_id=1))
    assert sink.alerts == []


def test_peer_surge_counts_distinct_outbound_peers_in_the_hour() -> None:
    eng, sink = baseline_engine(min_peers=20)
    feed_normal_days(eng, peers=3)
    t = H0 + 14 * HOUR
    for i in range(40):
        eng.on_flow(flow("10.0.0.5", f"203.0.113.{i + 1}", start=t + i, end=t + i, c2s_bytes=1, flow_id=500 + i))
    kinds = [a.kind for a in sink.alerts]
    assert kinds == ["peer_surge"] and sink.alerts[0].details["observed"] >= 20 and sink.alerts[0].details["baseline"] == 3


def test_no_alert_while_the_host_is_still_learning_or_has_too_few_hours() -> None:
    eng, sink = baseline_engine(learning_hours=100.0)  # 14 時間では学習が終わらない
    feed_normal_days(eng)
    t = H0 + 14 * HOUR
    eng.on_flow(flow("10.0.0.5", "198.51.100.1", start=t, end=t, c2s_bytes=9_000_000, flow_id=1))
    assert sink.alerts == []
    eng2, sink2 = baseline_engine(min_samples=20)  # 通信のあった時間が足りない
    feed_normal_days(eng2)
    eng2.on_flow(flow("10.0.0.5", "198.51.100.1", start=t, end=t, c2s_bytes=9_000_000, flow_id=1))
    assert sink2.alerts == []


def test_each_host_is_judged_against_its_own_baseline() -> None:
    eng, sink = baseline_engine()
    feed_normal_days(eng, "10.0.0.5", out=100)
    feed_normal_days(eng, "10.0.0.6", out=3_000_000)  # こちらは普段から大量(量は同じでも、このホストには普通)
    t = H0 + 14 * HOUR
    eng.on_flow(flow("10.0.0.6", "198.51.100.1", start=t, end=t, c2s_bytes=3_100_000, flow_id=1))
    assert sink.alerts == []
    eng.on_flow(flow("10.0.0.5", "198.51.100.1", start=t, end=t, c2s_bytes=3_100_000, flow_id=2))
    assert [a.src for a in sink.alerts] == ["10.0.0.5"]


def test_cooldown_applies_to_repeated_surge_alerts_of_the_same_host() -> None:
    eng, sink = baseline_engine()
    feed_normal_days(eng)
    t = H0 + 14 * HOUR
    for i in range(5):
        eng.on_flow(flow("10.0.0.5", "198.51.100.1", start=t + i, end=t + i, c2s_bytes=2_000_000, flow_id=700 + i))
    assert len(sink.alerts) == 1 and eng.stats().suppressed_cooldown >= 1


def test_disabling_history_while_baseline_is_enabled_is_a_config_error() -> None:
    with pytest.raises(ValueError, match="history"):
        DetectConfig(history=HistoryConfig(enabled=False))
    DetectConfig(history=HistoryConfig(enabled=False), baseline=BaselineConfig(enabled=False))
    for bad in ({"window_hours": 0}, {"min_samples": 0}, {"k_mad": 0}, {"min_samples": 500, "window_hours": 10}):
        with pytest.raises(ValueError):
            BaselineConfig(**bad)
    with pytest.raises(ValueError):
        HistoryConfig(max_entries=0)
    with pytest.raises(ValueError):
        HistoryConfig(learning_hours=-1)


# ---------------------------------------------------------------- 既存アラートへの根拠付け
class _Fake:
    """決まったアラートを 1 つ出すだけの検知器(根拠付けの試験用)。"""

    name = "fake"
    cooldown_s = 1.0
    key_by_dst = True
    wants_packets = wants_events = wants_features = wants_history = False
    wants_flows = True
    blind = 0

    def __init__(self, emit, ctx, src: str, dst: str, conf: Confidence = Confidence.MEDIUM) -> None:
        self.emit, self.ctx, self.src, self.dst, self.conf = emit, ctx, src, dst, conf

    def on_flow(self, record) -> None:
        self.emit(Alert(record.end_ns, "fake", "k", Severity.MEDIUM, self.src, self.dst, "m", {"observed": 1}, confidence=self.conf))

    def on_packets(self, *_a) -> None: ...
    def tick(self, _n) -> None: ...
    def close(self) -> None: ...
    def tracked(self) -> int:
        return 0


def novelty_engine(src: str, dst: str, *, boost: bool = True, conf: Confidence = Confidence.MEDIUM):
    cfg = DetectConfig(history=HistoryConfig(learning_hours=1.0, novelty_boost=boost), baseline=BaselineConfig(enabled=False))
    return engine_with(lambda emit, c: _Fake(emit, c, src, dst, conf), cfg, history=True)


def learned_engine(src: str, dst: str, **kw):
    eng, sink = novelty_engine(src, dst, **kw)
    eng._dets[0].wants_flows = False  # noqa: SLF001  学習のあいだは、検知器を動かさない(履歴だけ作る)
    eng._flow = []  # noqa: SLF001
    eng.on_flow(flow("10.0.0.5", "198.51.100.7", start=H0, end=H0))  # 学習の起点
    eng._flow = [eng._dets[0]]  # noqa: SLF001
    return eng, sink


def trigger(eng, t: float, peer: str = "198.51.100.7") -> None:
    eng.on_flow(flow("10.0.0.5", peer, start=t, end=t))


def test_new_peer_for_a_learned_host_raises_confidence_one_step_and_is_annotated() -> None:
    eng, sink = learned_engine("10.0.0.5", "203.0.113.50")
    trigger(eng, H0 + 2 * HOUR)
    (al,) = sink.alerts
    assert al.details["novelty"] == "new_peer" and al.confidence == Confidence.HIGH and al.severity == Severity.MEDIUM  # 重大度は変えない


def test_known_peer_is_annotated_without_changing_confidence() -> None:
    eng, sink = learned_engine("10.0.0.5", "198.51.100.7")
    trigger(eng, H0 + 2 * HOUR)
    assert sink.alerts[0].details["novelty"] == "known_peer" and sink.alerts[0].confidence == Confidence.MEDIUM


def test_nothing_is_added_while_learning_and_boost_can_be_turned_off() -> None:
    eng, sink = novelty_engine("10.0.0.5", "203.0.113.50")
    eng.on_flow(flow("10.0.0.5", "198.51.100.7", start=H0, end=H0))
    assert sink.alerts[0].details == {"observed": 1} and sink.alerts[0].confidence == Confidence.MEDIUM  # 学習中: 何も足さない
    eng2, sink2 = learned_engine("10.0.0.5", "203.0.113.50", boost=False)
    trigger(eng2, H0 + 2 * HOUR)
    assert sink2.alerts[0].details["novelty"] == "new_peer" and sink2.alerts[0].confidence == Confidence.MEDIUM


def test_confidence_never_goes_above_high_and_inbound_or_lan_alerts_are_left_alone() -> None:
    eng, sink = learned_engine("10.0.0.5", "203.0.113.50", conf=Confidence.HIGH)
    trigger(eng, H0 + 2 * HOUR)
    assert sink.alerts[0].confidence == Confidence.HIGH
    for src, dst in (("203.0.113.50", "10.0.0.5"), ("10.0.0.5", "10.0.0.6"), ("10.0.0.5", ""), ("", "203.0.113.50")):
        e, s = learned_engine(src, dst)
        trigger(e, H0 + 2 * HOUR)
        assert "novelty" not in s.alerts[0].details and s.alerts[0].confidence == Confidence.MEDIUM


def test_the_flow_that_triggers_an_alert_does_not_make_its_own_peer_known() -> None:
    eng, sink = learned_engine("10.0.0.5", "203.0.113.50")
    trigger(eng, H0 + 2 * HOUR, peer="203.0.113.50")  # このフロー自身が、相手を記録する
    assert sink.alerts[0].details["novelty"] == "new_peer"  # 記録は、検知のあと
    eng._dets[0].src, eng._dets[0].dst = "10.0.0.5", "203.0.113.50"  # noqa: SLF001
    trigger(eng, H0 + 3 * HOUR, peer="203.0.113.50")
    assert sink.alerts[-1].details["novelty"] == "known_peer"


def test_an_enrichment_failure_never_loses_the_alert() -> None:
    eng, sink = learned_engine("not-an-ip", "also-bad")
    trigger(eng, H0 + 2 * HOUR)
    assert len(sink.alerts) == 1 and "novelty" not in sink.alerts[0].details


def test_history_input_failure_is_isolated_and_the_engine_keeps_running() -> None:
    eng, sink = novelty_engine("10.0.0.5", "203.0.113.50")
    eng.history.on_flow = lambda r: (_ for _ in ()).throw(RuntimeError("x"))  # type: ignore[method-assign]
    for i in range(7):
        eng.on_flow(flow("10.0.0.5", "198.51.100.7", start=H0 + i, end=H0 + i))
    st = eng.stats()
    assert "history" in st.disabled and st.errors == 5 and len(sink.alerts) == 7  # 5 回で止まり、検知は続く


def test_stats_report_history_and_learning() -> None:
    eng, _ = novelty_engine("10.0.0.5", "203.0.113.50")
    eng.on_flow(flow("10.0.0.5", "198.51.100.7", start=H0, end=H0))
    st = eng.stats().to_dict()["history"]
    assert st["entries"] == 3 and st["learning"] == 1 and st["hosts"] == 1 and st["learning_left_s"] > 0
    assert eng.stats().tracked["history"] >= 3
    off = DetectionEngine(DetectConfig(history=HistoryConfig(enabled=False), baseline=BaselineConfig(enabled=False)))
    assert off.stats().history == {} and off.take_history() == ([], [])


# ---------------------------------------------------------------- 保存(メモリ / SQLite の同じ契約)と再起動
@pytest.fixture(params=["memory", "sqlite"])
def repo(request, tmp_path):
    r = make_repo(request.param, tmp_path)
    r.migrate()
    return r


def test_upsert_seen_keeps_the_earliest_first_and_latest_last(repo) -> None:
    repo.upsert_seen([SeenRow("h", "peer", "p", 100, 200), SeenRow("h", "peer", "q", 5, 6)])
    repo.upsert_seen([SeenRow("h", "peer", "p", 50, 150), SeenRow("h", "peer", "p", 120, 900)])
    rows = {(r.host, r.kind, r.value): r for r in repo.query_seen(10)}
    assert rows[("h", "peer", "p")] == SeenRow("h", "peer", "p", 50, 900) and rows[("h", "peer", "q")].last_ns == 6
    assert repo.upsert_seen([]) == 0 and repo.counts().seen == 2


def test_query_seen_is_newest_first_and_limited(repo) -> None:
    repo.upsert_seen([SeenRow("h", "peer", str(i), i, i * 10) for i in range(6)])
    assert [r.value for r in repo.query_seen(3)] == ["5", "4", "3"] and repo.query_seen(0) == []


def test_upsert_host_hours_keeps_the_larger_values_and_query_is_ordered(repo) -> None:
    repo.upsert_host_hours([HostHourRow("h", 7200, 100, 3), HostHourRow("h", 3600, 50, 2), HostHourRow("g", 3600, 1, 1)])
    repo.upsert_host_hours([HostHourRow("h", 7200, 80, 9)])  # 再起動で数え直した小さい値は、大きい方を減らさない
    assert repo.query_host_hours(0) == [HostHourRow("g", 3600, 1, 1), HostHourRow("h", 3600, 50, 2), HostHourRow("h", 7200, 100, 9)]
    assert [r.hour_s for r in repo.query_host_hours(7200)] == [7200] and repo.counts().host_hours == 3


def test_purge_history_removes_old_seen_by_last_seen_and_old_hours_by_hour_end(repo) -> None:
    day = 86_400 * NS
    now = 200 * day
    repo.upsert_seen([SeenRow("h", "peer", "old", 0, 100 * day), SeenRow("h", "peer", "new", 0, 190 * day)])
    old_hour, new_hour = (100 * 86_400) // 3600 * 3600, (199 * 86_400) // 3600 * 3600
    repo.upsert_host_hours([HostHourRow("h", old_hour, 1, 1), HostHourRow("h", new_hour, 1, 1)])
    assert repo.purge_batch("history", now - 90 * day, 100) == 2
    assert [r.value for r in repo.query_seen(10)] == ["new"] and [r.hour_s for r in repo.query_host_hours(0)] == [new_hour]
    assert repo.purge_batch("history", now - 90 * day, 100) == 0


def test_purge_history_respects_the_batch_limit(repo) -> None:
    repo.upsert_seen([SeenRow("h", "peer", str(i), 0, i) for i in range(5)])
    assert repo.purge_batch("history", 10**9, 3) == 3 and repo.counts().seen == 2


def test_a_restart_keeps_learning_known_peers_and_the_hour_in_progress(repo) -> None:
    cfg = DetectConfig(history=HistoryConfig(learning_hours=1.0), baseline=bcfg())

    def make():
        return engine_with(lambda emit, c: BaselineDetector(cfg.baseline, emit, c), cfg, history=True)

    eng, _ = make()
    feed_normal_days(eng)
    t = H0 + 14 * HOUR
    eng.on_flow(flow("10.0.0.5", "198.51.100.1", start=t, end=t, c2s_bytes=400, flow_id=1))  # 再起動の前の、途中の 1 時間
    seen, hours = eng.take_history(10_000)
    repo.upsert_seen(seen)
    repo.upsert_host_hours(hours)

    eng2, sink2 = make()  # 再起動(空のメモリから、DB を読み込む)
    eng2.history.load(repo.query_seen(10_000), repo.query_host_hours(0))
    now = (H0 + 15 * HOUR) * NS
    assert eng2.history.learned("10.0.0.5", now)  # 学習は、やり直しにならない
    assert eng2.history.peer_novelty("10.0.0.5", "198.51.100.1", now) == "known_peer"  # 同じ相手を、また「初めて」と言わない
    assert eng2.history.peer_novelty("10.0.0.5", "203.0.113.99", now) == "new_peer"
    t2 = H0 + 14 * HOUR + 120
    eng2.on_flow(flow("10.0.0.5", "198.51.100.1", start=t2, end=t2, c2s_bytes=3_000_000, flow_id=2))  # 基準線も続いている
    assert [a.kind for a in sink2.alerts] == ["traffic_surge"]
    assert eng2.history.baseline.current("10.0.0.5")[0] >= 3_000_400  # 途中だった 400 バイトから続けて数える


def test_writer_persists_history_rows(repo) -> None:
    from netsentinel.storage.writer import StorageWriter

    w = StorageWriter(repo, repo.start_run(1), start=False)
    w.add_seen(SeenRow("h", "peer", "p", 1, 2))
    w.add_hour(HostHourRow("h", 3600, 5, 1))
    assert w.pump(force=True) == 2
    st = w.stats()
    assert st.written_history == 2 and st.dropped_history == 0 and repo.counts().seen == 1 and repo.counts().host_hours == 1
    w.close()


def test_writer_history_queue_is_bounded_and_counts_drops(repo) -> None:
    from netsentinel.storage.writer import HISTORY_QUEUE_MAX, StorageWriter

    w = StorageWriter(repo, repo.start_run(1), start=False)
    for i in range(HISTORY_QUEUE_MAX + 10):
        w.add_seen(SeenRow("h", "peer", str(i), 1, 2))
    assert w.stats().dropped_history == 10 and w.stats().lost >= 10
    w.close()


# ---------------------------------------------------------------- 本物のフレームを Monitor に流す(フロー表 → エンジン → 履歴 → 基準線)
def _wan_frames(hours: int, burst: bool):
    import analysis_builders as ab
    from test_live import frame

    from netsentinel.core.models import Direction

    def pkt(t, peer, sport, flags, d, payload=b""):
        src, dst = ("10.0.0.5", peer) if d == Direction.OUT else (peer, "10.0.0.5")
        sp, dp = (sport, 443) if d == Direction.OUT else (443, sport)
        seg = ab.tcp(sp, dp, flags=flags, payload=payload, src_ip=ab.ipaddress.ip_address(src).packed, dst_ip=ab.ipaddress.ip_address(dst).packed)
        return frame(t, ab.ethernet(ab.ipv4(6, seg, src, dst), 0x0800), d)

    out = []
    base = float(H0)
    for hour in range(hours):
        for j in range(3):  # 普段の 1 時間: 3 本の短い通信(数百バイト)
            t, peer, sport = base + hour * HOUR + 100 + (hour * 1237 + j * 411) % 3000, f"198.51.100.{j + 1}", 41000 + j  # 規則的に見えない(ビーコンにならない)ように、ずらす
            out += [pkt(t, peer, sport, 0x02, Direction.OUT), pkt(t + 0.01, peer, sport, 0x12, Direction.IN), pkt(t + 0.02, peer, sport, 0x10, Direction.OUT),
                    pkt(t + 0.03, peer, sport, 0x18, Direction.OUT, b"x" * 200), pkt(t + 0.04, peer, sport, 0x11, Direction.OUT), pkt(t + 0.05, peer, sport, 0x11, Direction.IN)]
    if burst:  # hours 時間目に、1 本の接続で 80 KB 送る
        t = base + hours * HOUR + 100
        out += [pkt(t, "203.0.113.77", 42000, 0x02, Direction.OUT), pkt(t + 0.01, "203.0.113.77", 42000, 0x12, Direction.IN), pkt(t + 0.02, "203.0.113.77", 42000, 0x10, Direction.OUT)]
        out += [pkt(t + 0.1 + i * 0.01, "203.0.113.77", 42000, 0x18, Direction.OUT, b"y" * 1400) for i in range(60)]
    return out


def _run_wan(hours: int, burst: bool):
    from netsentinel.pipeline import Pipeline
    from netsentinel.service.monitor import Monitor
    from test_detect_integration import GeneratedSource

    alerts: list[Alert] = []
    cfg = DetectConfig(history=HistoryConfig(learning_hours=2.0), baseline=bcfg(min_bytes_out=20_000))
    m = Monitor("synthetic", wall_clock=False, detect_config=cfg, on_alert=[alerts.append])
    Pipeline(GeneratedSource(iter(_wan_frames(hours, burst))), [m.make_sink()], overflow="block").run()
    m.finish()
    return alerts, m


def test_real_frames_a_burst_after_a_quiet_day_is_reported_and_a_quiet_day_alone_is_not() -> None:
    quiet, m0 = _run_wan(14, burst=False)
    assert quiet == [] and m0.detect.stats().errors == 0
    assert m0.detect.history.seen.get("10.0.0.5", "peer", "198.51.100.1") is not None
    alerts, m = _run_wan(14, burst=True)
    assert [(a.detector, a.kind, a.src) for a in alerts] == [("baseline", "traffic_surge", "10.0.0.5")] and m.detect.stats().errors == 0
    assert alerts[0].details["observed"] >= 80_000 and alerts[0].details["baseline"] < 2000
