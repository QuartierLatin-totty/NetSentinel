"""Repository の契約テスト。メモリ / SQLite(メモリ・ファイル)/ PostgreSQL(NETSENTINEL_TEST_PG_DSN があるときだけ)に、同じテストを当てる。"""

from __future__ import annotations

import pytest
from storage_helpers import KINDS, NS, T0, make_repo, mkcounters, mkflow

from netsentinel.core.errors import StorageError
from netsentinel.core.models import Counters, FlowQuery, HealthEvent, TrafficRow
from netsentinel.storage import LATEST_VERSION


@pytest.fixture(params=KINDS)
def repo(request, tmp_path):
    r = make_repo(request.param, tmp_path)
    r.migrate()
    yield r
    r.close()


@pytest.fixture
def run(repo) -> int:
    return repo.start_run(T0, "eth0", {"v": 1})


# ---------------------------------------------------------------- スキーマ・run
def test_migrate_is_idempotent(repo) -> None:
    assert repo.schema_version() == LATEST_VERSION and repo.migrate() == []
    assert repo.counts().schema_version == LATEST_VERSION


@pytest.mark.parametrize("kind", [k for k in KINDS if k != "postgres"] + ["postgres"])
def test_fresh_repository_has_schema_version_zero(kind, tmp_path) -> None:
    r = make_repo(kind, tmp_path)
    assert r.schema_version() == 0 and r.counts().schema_version == 0
    assert r.migrate() == list(range(1, LATEST_VERSION + 1))
    r.close()


def test_run_lifecycle(repo) -> None:
    a = repo.start_run(100, "eth0", {"host": "x", "n": 1})
    b = repo.start_run(200)
    assert a != b
    runs = repo.runs()
    assert [r.run_id for r in runs] == [b, a]  # 新しい順
    assert runs[1].iface == "eth0" and runs[1].meta == {"host": "x", "n": 1} and runs[1].ended_ns is None and runs[1].end_reason == ""
    repo.end_run(a, 150, "stopped")
    got = {r.run_id: r for r in repo.runs()}
    assert got[a].ended_ns == 150 and got[a].end_reason == "stopped" and got[b].ended_ns is None
    assert len(repo.runs(limit=1)) == 1


def test_end_unknown_run_fails(repo) -> None:
    with pytest.raises(StorageError):
        repo.end_run(99999, 1, "x")


def test_close_stale_runs_only_touches_open_runs(repo) -> None:
    a, b, c = repo.start_run(1), repo.start_run(2), repo.start_run(3)
    repo.end_run(b, 10, "stopped")
    assert repo.close_stale_runs(500) == 2
    got = {r.run_id: r for r in repo.runs()}
    assert (got[a].ended_ns, got[a].end_reason) == (500, "unclean") and (got[c].ended_ns, got[c].end_reason) == (500, "unclean")
    assert (got[b].ended_ns, got[b].end_reason) == (10, "stopped")  # 正常終了は上書きしない
    assert repo.close_stale_runs(600) == 0


def test_meta_roundtrips_unicode(repo) -> None:
    rid = repo.start_run(1, "lo", {"メモ": "日本語 ✓"})
    assert next(r for r in repo.runs() if r.run_id == rid).meta == {"メモ": "日本語 ✓"}


# ---------------------------------------------------------------- フロー
def test_flow_roundtrip_is_exact(repo, run) -> None:
    flows = [mkflow(0), mkflow(1, v6=True), mkflow(2, end_reason=None, tcp_state=0, midstream=True, answered=False, vlan=100, proto=17),
             mkflow(3, c2s_bytes=2**62, s2c_bytes=2**62 - 1, start_ns=0, end_ns=2**62)]
    assert repo.insert_flows(run, flows) == 4
    got = repo.query_flows(FlowQuery(limit=100))
    assert sorted(got, key=lambda f: f.flow_id) == flows  # 全フィールドが、型も含めて同じ
    assert all(isinstance(f.client_addr, bytes) and isinstance(f.midstream, bool) for f in got)


def test_duplicate_flows_are_ignored_and_counted_correctly(repo, run) -> None:
    f = [mkflow(i) for i in range(5)]
    assert repo.insert_flows(run, f) == 5
    assert repo.insert_flows(run, f) == 0  # 再試行しても増えない
    assert repo.insert_flows(run, f[3:] + [mkflow(10)]) == 1  # 一部が重複: 新しい分だけ
    assert repo.counts().flows == 6


def test_same_flow_id_in_different_runs_or_segments_is_distinct(repo) -> None:
    r1, r2 = repo.start_run(1), repo.start_run(2)
    base = mkflow(0)
    assert repo.insert_flows(r1, [base]) == 1
    assert repo.insert_flows(r2, [base]) == 1  # 再起動すると flow_id は 1 から振り直される
    from dataclasses import replace

    assert repo.insert_flows(r1, [replace(base, segment=1)]) == 1
    assert repo.counts().flows == 3


def test_insert_flows_empty_is_a_noop(repo, run) -> None:
    assert repo.insert_flows(run, []) == 0 and repo.counts().flows == 0


def test_insert_flows_into_unknown_run_fails(repo) -> None:
    with pytest.raises(StorageError):
        repo.insert_flows(424242, [mkflow(0)])
    assert repo.counts().flows == 0


def test_query_orders_newest_first_and_ties_by_insertion(repo, run) -> None:
    repo.insert_flows(run, [mkflow(0, run_end=T0 + 5), mkflow(1, run_end=T0 + 9), mkflow(2, run_end=T0 + 5), mkflow(3, run_end=T0 + 1)])
    ids = [f.flow_id for f in repo.query_flows(FlowQuery())]
    assert ids == [2, 3, 1, 4]  # end_ns の降順。同じ end_ns は、あとから入れた方が先
    assert [f.flow_id for f in repo.query_flows(FlowQuery(limit=2))] == [2, 3]


def test_query_time_range_is_half_open(repo, run) -> None:
    repo.insert_flows(run, [mkflow(i) for i in range(10)])  # end_ns = T0 + i 秒
    ids = lambda q: sorted(f.flow_id for f in repo.query_flows(q))  # noqa: E731
    assert ids(FlowQuery(since_ns=T0 + 3 * NS)) == [4, 5, 6, 7, 8, 9, 10]  # since は含む
    assert ids(FlowQuery(until_ns=T0 + 3 * NS)) == [1, 2, 3]  # until は含まない
    assert ids(FlowQuery(since_ns=T0 + 3 * NS, until_ns=T0 + 6 * NS)) == [4, 5, 6]
    assert ids(FlowQuery(since_ns=T0 + 3 * NS, until_ns=T0 + 3 * NS)) == []


def test_query_by_address_matches_either_side_and_family(repo, run) -> None:
    a, b = mkflow(0), mkflow(1)
    v6 = mkflow(2, v6=True)
    repo.insert_flows(run, [a, b, v6])
    ids = lambda **kw: sorted(f.flow_id for f in repo.query_flows(FlowQuery(**kw)))  # noqa: E731
    assert ids(addr="10.0.0.0") == [1] and ids(addr="10.0.0.1") == [2]
    assert ids(addr="93.184.216.34") == [1, 2]  # server 側でも一致
    assert ids(addr="2001:db8::3") == [3] and ids(addr="2001:db8:ffff::1") == [3]
    assert ids(addr="10.9.9.9") == []
    with pytest.raises(ValueError):
        repo.query_flows(FlowQuery(addr="not-an-ip"))


def test_query_by_port_proto_and_run(repo) -> None:
    r1, r2 = repo.start_run(1), repo.start_run(2)
    repo.insert_flows(r1, [mkflow(0, server_port=53, proto=17, client_port=5000), mkflow(1)])
    repo.insert_flows(r2, [mkflow(2, client_port=53, proto=6)])
    ids = lambda **kw: sorted(f.flow_id for f in repo.query_flows(FlowQuery(**kw)))  # noqa: E731
    assert ids(port=53) == [1, 3]  # client / server どちらでも
    assert ids(port=53, proto=17) == [1] and ids(proto=6) == [2, 3]
    assert ids(run_id=r2) == [3] and ids(run_id=r1, port=53) == [1]
    assert ids(port=0) == []


def test_query_combines_conditions_with_and(repo, run) -> None:
    repo.insert_flows(run, [mkflow(i) for i in range(6)])
    got = repo.query_flows(FlowQuery(addr="93.184.216.34", port=443, proto=6, since_ns=T0 + 2 * NS, until_ns=T0 + 5 * NS))
    assert sorted(f.flow_id for f in got) == [3, 4, 5]


def test_sql_injection_attempts_are_inert(repo, run) -> None:
    repo.insert_flows(run, [mkflow(0)])
    for evil in ["1.2.3.4' OR '1'='1", "1.2.3.4; DROP TABLE flows;--", "' OR 1=1 --"]:
        with pytest.raises(ValueError):
            repo.query_flows(FlowQuery(addr=evil))
    assert repo.counts().flows == 1
    rid = repo.start_run(5, "x'); DROP TABLE runs;--", {"k": "'; DROP TABLE runs;--"})
    assert next(r for r in repo.runs() if r.run_id == rid).iface == "x'); DROP TABLE runs;--"
    repo.insert_events(run, [HealthEvent(1, 1, "c'; DROP TABLE health_events;--", "m'\"\\%_")])
    assert repo.query_events()[0].message == "m'\"\\%_"


# ---------------------------------------------------------------- 分の通信量
def test_traffic_is_additive_per_minute(repo) -> None:
    m = T0 // NS // 60 * 60
    repo.add_traffic([TrafficRow(m, mkcounters(1)), TrafficRow(m + 60, mkcounters(2))])
    repo.add_traffic([TrafficRow(m, mkcounters(3))])  # 別の起動が、同じ分を数えた
    pts = repo.query_traffic(m, m + 120)
    assert [p.start_ns for p in pts] == [m * NS, (m + 60) * NS] and all(p.width_s == 60 for p in pts)
    assert pts[0].counters == mkcounters(4) and pts[1].counters == mkcounters(2)
    assert repo.counts().traffic_minutes == 2


def test_traffic_same_minute_twice_in_one_call_adds(repo) -> None:
    repo.add_traffic([TrafficRow(600, mkcounters(1)), TrafficRow(600, mkcounters(1))])
    assert repo.query_traffic(0, 10_000)[0].counters == mkcounters(2)


def test_traffic_query_range_is_half_open_and_sorted(repo) -> None:
    repo.add_traffic([TrafficRow(s, Counters(packets_in=s)) for s in (300, 120, 180, 240)])
    assert [p.start_ns // NS for p in repo.query_traffic(120, 300)] == [120, 180, 240]
    assert repo.query_traffic(301, 400) == [] and repo.add_traffic([]) == 0


def test_traffic_large_values(repo) -> None:
    big = Counters(bytes_in=2**62, packets_in=2**40)
    repo.add_traffic([TrafficRow(60, big)])
    assert repo.query_traffic(0, 120)[0].counters == big


# ---------------------------------------------------------------- イベント
def test_events_roundtrip_and_order(repo, run) -> None:
    evs = [HealthEvent(30, 1, "drops", "取りこぼし"), HealthEvent(10, 2, "capture_down", "agent 停止"), HealthEvent(30, 0, "ok", "回復")]
    assert repo.insert_events(run, evs) == 3
    got = repo.query_events()
    assert [(e.ts_ns, e.code) for e in got] == [(30, "ok"), (30, "drops"), (10, "capture_down")]  # 新しい順、同時刻は後から入れた方が先
    assert all(e.run_id == run for e in got) and got[2].level == 2 and got[1].message == "取りこぼし"
    assert [e.code for e in repo.query_events(since_ns=30)] == ["ok", "drops"]  # since は含む
    assert len(repo.query_events(limit=1)) == 1


def test_events_for_unknown_run_fail(repo) -> None:
    with pytest.raises(StorageError):
        repo.insert_events(777, [HealthEvent(1, 1, "c", "m")])
    assert repo.counts().events == 0


# ---------------------------------------------------------------- 保存期間
def test_purge_flows_boundary_oldest_first_and_batching(repo, run) -> None:
    repo.insert_flows(run, [mkflow(i) for i in range(10)])  # end_ns = T0 + i 秒
    cutoff = T0 + 5 * NS  # i = 0..4 が対象。i = 5(ちょうど境界)は残す
    assert repo.purge_batch("flows", cutoff, 2) == 2
    assert sorted(f.flow_id for f in repo.query_flows(FlowQuery())) == [3, 4, 5, 6, 7, 8, 9, 10]  # 古い方から
    assert repo.purge_batch("flows", cutoff, 100) == 3
    assert repo.purge_batch("flows", cutoff, 100) == 0
    assert sorted(f.flow_id for f in repo.query_flows(FlowQuery())) == [6, 7, 8, 9, 10]


def test_purge_traffic_boundary_with_unaligned_cutoff(repo) -> None:
    repo.add_traffic([TrafficRow(s, Counters(packets_in=1)) for s in (0, 60, 120, 180)])
    assert repo.purge_batch("traffic", 120 * NS, 10) == 2  # 開始が cutoff より前の分だけ(120 ちょうどは残す)
    assert [p.start_ns // NS for p in repo.query_traffic(0, 1000)] == [120, 180]
    assert repo.purge_batch("traffic", 120 * NS + 1, 10) == 1  # 1ns 過ぎたら、120 の分も対象
    assert repo.purge_batch("traffic", 180 * NS - 1, 10) == 0  # 端数の cutoff でも、早まって消さない
    assert [p.start_ns // NS for p in repo.query_traffic(0, 1000)] == [180]


def test_purge_events_and_limit(repo, run) -> None:
    repo.insert_events(run, [HealthEvent(t, 1, "c", "m") for t in (1, 2, 3, 4, 5)])
    assert repo.purge_batch("events", 4, 2) == 2 and repo.purge_batch("events", 4, 2) == 1
    assert [e.ts_ns for e in repo.query_events()] == [5, 4]


def test_purge_runs_keeps_runs_with_data_and_running_runs(repo) -> None:
    old = repo.start_run(1)
    with_flows = repo.start_run(2)
    with_events = repo.start_run(3)
    running = repo.start_run(4)
    for r in (old, with_flows, with_events):
        repo.end_run(r, 10, "stopped")
    repo.insert_flows(with_flows, [mkflow(0)])
    repo.insert_events(with_events, [HealthEvent(1, 1, "c", "m")])
    assert repo.purge_batch("runs", 1000, 10) == 1  # データの無い、終わった run だけ
    assert sorted(r.run_id for r in repo.runs()) == sorted([with_flows, with_events, running])
    assert repo.purge_batch("flows", 2 * T0, 100) == 1  # mkflow の end_ns は T0 付近
    assert repo.purge_batch("events", 10**18, 100) == 1
    assert repo.purge_batch("runs", 1000, 10) == 2  # 参照が無くなったら消せる
    assert [r.run_id for r in repo.runs()] == [running]  # 実行中(終了が記録されていない)は決して消さない
    assert repo.purge_batch("runs", 2 * T0, 10) == 0


def test_purge_runs_respects_cutoff(repo) -> None:
    a = repo.start_run(1)
    repo.end_run(a, 100, "stopped")
    assert repo.purge_batch("runs", 100, 10) == 0 and repo.purge_batch("runs", 101, 10) == 1


def test_purge_validates_arguments(repo) -> None:
    with pytest.raises(ValueError):
        repo.purge_batch("nope", 1, 1)
    with pytest.raises(ValueError):
        repo.purge_batch("flows", 1, 0)


def test_counts(repo, run) -> None:
    repo.insert_flows(run, [mkflow(0), mkflow(1)])
    repo.add_traffic([TrafficRow(60, mkcounters())])
    repo.insert_events(run, [HealthEvent(1, 1, "c", "m")])
    c = repo.counts()
    assert (c.runs, c.flows, c.traffic_minutes, c.events, c.schema_version) == (1, 2, 1, 1, LATEST_VERSION)


def test_closed_repository_refuses(repo) -> None:
    repo.close()
    with pytest.raises(StorageError):
        repo.counts()
    repo.close()  # 何度でも安全


def test_flow_query_validation() -> None:
    for kw in (dict(limit=0), dict(limit=10_001), dict(port=70000), dict(port=-1), dict(proto=256)):
        with pytest.raises(ValueError):
            FlowQuery(**kw)
