"""エンドポイントの中身(HTTP を介さず、dispatch を直接呼ぶ)。履歴は、メモリと SQLite の両方の Repository で。"""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest
from storage_helpers import NS, T0, mkcounters, mkflow

from netsentinel.api import ApiContext, SnapshotHub
from netsentinel.api.params import ApiHttpError
from netsentinel.api.routes import dispatch
from netsentinel.core.errors import StorageError
from netsentinel.core.models import Counters, HealthEvent, TrafficRow
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector


@pytest.fixture(params=["memory", "sqlite"])
def repo(request, tmp_path: Path):
    r = MemoryRepository() if request.param == "memory" else SqlRepository(SqliteConnector(tmp_path / "a.db"))
    r.migrate()
    yield r
    r.close()


def ctx_for(repo=None, *, now_ns: int = T0 + 10_000 * NS, **kw) -> ApiContext:
    return ApiContext(hub=kw.pop("hub", SnapshotHub()), repo=repo, clock_ns=lambda: now_ns, **kw)


def call(ctx: ApiContext, path: str, query: str = "") -> tuple[int, dict]:
    status, body = dispatch(ctx, path, query)
    return status, json.loads(body)


def err(ctx: ApiContext, path: str, query: str = "") -> ApiHttpError:
    with pytest.raises(ApiHttpError) as ei:
        dispatch(ctx, path, query)
    return ei.value


def fill_flows(repo, n: int = 50) -> int:
    run = repo.start_run(T0, "eth0")
    repo.insert_flows(run, [mkflow(i, proto=17 if i % 5 == 0 else 6, server_port=53 if i % 5 == 0 else 443) for i in range(n)])
    return run


# ---------------------------------------------------------------- フロー(履歴)
def test_flows_default_page_is_newest_first(repo) -> None:
    fill_flows(repo)
    _, doc = call(ctx_for(repo), "/api/v1/flows")
    ends = [f["end_ns"] for f in doc["flows"]]
    assert ends == sorted(ends, reverse=True) and len(ends) == 50 and doc["has_more"] is False
    assert doc["flows"][0]["end_ns"] == T0 + 49 * NS and doc["limit"] == 100 and doc["offset"] == 0 and doc["count"] == 50


def test_flows_paging_covers_everything_exactly_once(repo) -> None:
    fill_flows(repo, 53)
    ctx = ctx_for(repo)
    seen, offset = [], 0
    while True:
        _, doc = call(ctx, "/api/v1/flows", f"limit=10&offset={offset}")
        seen += [f["flow_id"] for f in doc["flows"]]
        if not doc["has_more"]:
            break
        offset += 10
        assert doc["count"] == 10
    assert sorted(seen) == list(range(1, 54)) and len(seen) == len(set(seen))  # 全部・重複なし
    assert seen == sorted(seen, reverse=True)  # 新しい順のまま


def test_flows_has_more_is_exact_at_the_boundary(repo) -> None:
    fill_flows(repo, 20)
    ctx = ctx_for(repo)
    assert call(ctx, "/api/v1/flows", "limit=20")[1]["has_more"] is False
    assert call(ctx, "/api/v1/flows", "limit=19")[1]["has_more"] is True
    d = call(ctx, "/api/v1/flows", "limit=10&offset=10")[1]
    assert d["count"] == 10 and d["has_more"] is False
    assert call(ctx, "/api/v1/flows", "limit=10&offset=20")[1]["count"] == 0


def test_flows_paging_is_not_confused_by_identical_end_times(repo) -> None:
    run = repo.start_run(T0, "eth0")
    repo.insert_flows(run, [mkflow(i, run_end=T0 + 5 * NS) for i in range(30)])  # 全部が同じ end_ns
    ctx = ctx_for(repo)
    ids = []
    for off in (0, 10, 20):
        ids += [f["flow_id"] for f in call(ctx, "/api/v1/flows", f"limit=10&offset={off}")[1]["flows"]]
    assert sorted(ids) == list(range(1, 31))  # 同時刻でも、取りこぼし・重複がない


def test_flows_filters_match_a_direct_oracle(repo) -> None:
    fill_flows(repo, 60)
    ctx = ctx_for(repo)
    all_ids = {f["flow_id"]: f for f in call(ctx, "/api/v1/flows", "limit=1000")[1]["flows"]}
    for query, pred in [
        ("proto=17", lambda f: f["proto"] == 17), ("port=53", lambda f: 53 in (f["client_port"], f["server_port"])),
        ("addr=93.184.216.34", lambda f: f["server"] == "93.184.216.34"), ("addr=10.0.0.7", lambda f: f["client"] == "10.0.0.7"),
        (f"since={(T0 + 30 * NS) // NS}", lambda f: f["end_ns"] >= T0 + 30 * NS),
        (f"until={(T0 + 30 * NS) // NS}", lambda f: f["end_ns"] < T0 + 30 * NS),
        (f"since={(T0 + 10 * NS) // NS}&until={(T0 + 20 * NS) // NS}&proto=6", lambda f: T0 + 10 * NS <= f["end_ns"] < T0 + 20 * NS and f["proto"] == 6),
    ]:
        got = {f["flow_id"] for f in call(ctx, "/api/v1/flows", query + "&limit=1000")[1]["flows"]}
        assert got == {i for i, f in all_ids.items() if pred(f)}, query
        assert got, query


def test_flows_filter_by_run_and_relative_time(repo) -> None:
    r1 = repo.start_run(T0, "eth0")
    repo.insert_flows(r1, [mkflow(0)])
    r2 = repo.start_run(T0 + 100 * NS, "eth0")
    repo.insert_flows(r2, [mkflow(1)])
    ctx = ctx_for(repo, now_ns=T0 + 3600 * NS)
    assert [f["flow_id"] for f in call(ctx, "/api/v1/flows", f"run_id={r2}")[1]["flows"]] == [2]
    assert len(call(ctx, "/api/v1/flows", "since=1h")[1]["flows"]) == 2
    assert len(call(ctx, "/api/v1/flows", "since=30m")[1]["flows"]) == 0  # 相対指定は「いま」から


def test_flows_ipv6_address_filter(repo) -> None:
    run = repo.start_run(T0, "eth0")
    repo.insert_flows(run, [mkflow(0, v6=True), mkflow(1)])
    d = call(ctx_for(repo), "/api/v1/flows", "addr=2001:db8:0:0:0:0:0:1")[1]  # 別の書き方でも一致する(正規化)
    assert [f["client"] for f in d["flows"]] == ["2001:db8::1"]


@pytest.mark.parametrize("query", [
    "limit=0", "limit=1001", "offset=9001", "limit=1000&offset=9000", "limit=100&offset=9900", "port=70000", "proto=256", "run_id=0",
    "addr=nope", "since=nope", "unknown=1", "limit=1&limit=2", "sort=bytes",
])
def test_flows_bad_parameters_are_400(repo, query) -> None:
    e = err(ctx_for(repo), "/api/v1/flows", query)
    assert e.status == 400 and e.code == "bad_request"


def test_flows_window_limit_is_exactly_9999(repo) -> None:
    fill_flows(repo, 3)
    assert call(ctx_for(repo), "/api/v1/flows", "limit=999&offset=9000")[0] == 200  # 9999
    assert err(ctx_for(repo), "/api/v1/flows", "limit=1000&offset=9000").status == 400  # 10000


def test_flow_json_has_strings_not_bytes(repo) -> None:
    fill_flows(repo, 1)
    f = call(ctx_for(repo), "/api/v1/flows")[1]["flows"][0]
    assert f["client"] == "10.0.0.0" and f["tcp_state"] == "CLOSED" and f["end_reason"] == "CLOSED" and f["s2c_bytes"] == (1 << 40)


# ---------------------------------------------------------------- 通信量
def fill_traffic(repo, minutes: int = 200) -> dict[int, Counters]:
    rng = random.Random(3)
    base = (T0 // NS) // 60 * 60
    rows = {base + 60 * i: Counters(*(rng.randrange(0, 1000) for _ in Counters._fields)) for i in range(minutes)}
    repo.add_traffic([TrafficRow(s, c) for s, c in rows.items()])
    return rows


def test_traffic_resolution_60_returns_the_stored_minutes(repo) -> None:
    rows = fill_traffic(repo, 30)
    start = min(rows)
    _, doc = call(ctx_for(repo), "/api/v1/traffic", f"since={start}&until={start + 30 * 60}")
    assert doc["resolution_s"] == 60 and len(doc["points"]) == 30
    for p in doc["points"]:
        c = rows[p["start_s"]]
        assert p["packets"] == c.packets and p["bytes"] == c.bytes and p["tcp_packets"] == c.tcp_packets


@pytest.mark.parametrize("res", [300, 900, 3600])
def test_traffic_aggregation_matches_an_independent_sum(repo, res) -> None:
    rows = fill_traffic(repo, 200)
    start = min(rows)
    _, doc = call(ctx_for(repo), "/api/v1/traffic", f"since={start}&until={start + 200 * 60}&resolution={res}")
    expected: dict[int, list[int]] = {}
    for s, c in rows.items():
        b = s // res * res
        acc = expected.setdefault(b, [0, 0])
        acc[0] += c.packets
        acc[1] += c.bytes
    assert {p["start_s"]: [p["packets"], p["bytes"]] for p in doc["points"]} == expected
    assert [p["start_s"] for p in doc["points"]] == sorted(expected)
    assert sum(p["packets"] for p in doc["points"]) == sum(c.packets for c in rows.values())  # 保存則: 粗くしても合計は同じ


def test_traffic_defaults_to_the_last_hour() -> None:
    r = MemoryRepository()
    r.migrate()
    now = T0 + 3600 * NS
    base = now // NS // 60 * 60
    r.add_traffic([TrafficRow(base - 7200, mkcounters()), TrafficRow(base - 600, mkcounters(2))])
    _, doc = call(ctx_for(r, now_ns=now), "/api/v1/traffic")
    assert [p["start_s"] for p in doc["points"]] == [base - 600] and doc["until_s"] == now // NS and doc["since_s"] == now // NS - 3600


@pytest.mark.parametrize("query", ["since=2h&until=3h", "resolution=7", "resolution=0", "since=30d", "since=100&until=100", "foo=1"])
def test_traffic_bad_ranges_are_400(repo, query) -> None:
    assert err(ctx_for(repo), "/api/v1/traffic", query).status == 400


def test_traffic_range_limit_scales_with_resolution(repo) -> None:
    assert err(ctx_for(repo), "/api/v1/traffic", "since=4d").status == 400  # 60 秒 × 5000 点 = 約 83 時間
    assert call(ctx_for(repo), "/api/v1/traffic", "since=3d")[0] == 200
    assert call(ctx_for(repo), "/api/v1/traffic", "since=30d&resolution=900")[0] == 200
    assert err(ctx_for(repo), "/api/v1/traffic", "since=60d&resolution=900").status == 400


# ---------------------------------------------------------------- イベント・run・保存
def test_events_runs_storage(repo) -> None:
    run = repo.start_run(T0, "eth0", {"host": "h"})
    repo.insert_events(run, [HealthEvent(T0 + 5 * NS, 2, "drops", "取りこぼし"), HealthEvent(T0 + 9 * NS, 0, "recovered", "回復")])
    repo.insert_flows(run, [mkflow(0)])
    ctx = ctx_for(repo, now_ns=T0 + 100 * NS)
    ev = call(ctx, "/api/v1/events")[1]["events"]
    assert [e["code"] for e in ev] == ["recovered", "drops"] and ev[1]["level_name"] == "CRITICAL" and ev[1]["message"] == "取りこぼし"
    assert [e["code"] for e in call(ctx, "/api/v1/events", "limit=1")[1]["events"]] == ["recovered"]
    assert call(ctx, "/api/v1/events", f"since={(T0 + 6 * NS) // NS}")[1]["events"][0]["code"] == "recovered"
    assert len(call(ctx, "/api/v1/events", f"since={(T0 + 6 * NS) // NS}")[1]["events"]) == 1
    runs = call(ctx, "/api/v1/runs")[1]["runs"]
    assert runs[0]["run_id"] == run and runs[0]["iface"] == "eth0" and runs[0]["meta"] == {"host": "h"} and runs[0]["ended_ns"] is None
    st = call(ctx, "/api/v1/storage")[1]
    assert st["runs"] == 1 and st["flows"] == 1 and st["events"] == 2 and st["schema_version"] >= 1


def test_unknown_event_level_does_not_break_the_response() -> None:
    r = MemoryRepository()
    r.migrate()
    run = r.start_run(T0)
    r.insert_events(run, [HealthEvent(T0, 7, "x", "m")])
    assert call(ctx_for(r, now_ns=T0 + NS), "/api/v1/events")[1]["events"][0]["level_name"] == "7"


def test_storage_counts_are_cached() -> None:
    r = MemoryRepository()
    r.migrate()
    calls = []
    real = r.counts
    r.counts = lambda: calls.append(1) or real()  # type: ignore[method-assign]
    now = [0.0]
    ctx = ctx_for(r, mono=lambda: now[0])
    for _ in range(5):
        call(ctx, "/api/v1/storage")
    assert calls == [1]
    now[0] = 31.0
    call(ctx, "/api/v1/storage")
    assert calls == [1, 1]


# ---------------------------------------------------------------- 保存が無い・壊れている
@pytest.mark.parametrize("path", ["/api/v1/flows", "/api/v1/traffic", "/api/v1/events", "/api/v1/runs", "/api/v1/storage"])
def test_history_endpoints_without_storage_are_404(path) -> None:
    e = err(ctx_for(None), path)
    assert e.status == 404 and e.code == "storage_disabled"


@pytest.mark.parametrize("retryable", [True, False])
def test_storage_errors_become_503_without_internal_details(retryable) -> None:
    class Broken(MemoryRepository):
        def query_flows(self, q):
            raise StorageError("password=hunter2 host=db.internal", retryable=retryable)

    r = Broken()
    r.migrate()
    e = err(ctx_for(r), "/api/v1/flows")
    assert e.status == 503 and e.code == "storage_unavailable" and "hunter2" not in e.message and "db.internal" not in e.message
    assert ("しばらく" in e.message) is retryable


def test_unknown_path_is_404() -> None:
    for p in ("/", "/api", "/api/v1", "/api/v1/", "/api/v1/nope", "/api/v1/flows/", "/api/v2/status", "/api/v1/ws2", "/../etc/passwd"):
        assert err(ctx_for(), p).status == 404, p


# ---------------------------------------------------------------- live
def test_status_snapshot_health() -> None:
    hub = SnapshotHub()
    ctx = ctx_for(None, hub=hub, status=lambda: {"version": "9.9", "mode": "live"})
    st = call(ctx, "/api/v1/status")[1]
    assert st["api_version"] == 1 and st["version"] == "9.9" and st["snapshot"] == {"seq": 0, "age_s": None}
    assert err(ctx, "/api/v1/snapshot").status == 503 and err(ctx, "/api/v1/health").status == 503  # まだ無い
    hub.publish(lambda: {"time": "2026-01-01T00:00:00Z", "health": {"level": "WARN", "issues": []}, "flows": {"top": []}})
    snap = call(ctx, "/api/v1/snapshot")[1]
    assert snap["type"] == "snapshot" and snap["seq"] == 1 and snap["data"]["health"]["level"] == "WARN"
    h = call(ctx, "/api/v1/health")[1]
    assert h == {"seq": 1, "time": "2026-01-01T00:00:00Z", "health": {"level": "WARN", "issues": []}}
    assert call(ctx, "/api/v1/status")[1]["snapshot"]["seq"] == 1


def test_snapshot_endpoint_returns_the_same_bytes_as_the_websocket_message() -> None:
    hub = SnapshotHub()
    hub.publish(lambda: {"time": "t", "health": {}})
    status, body = dispatch(ctx_for(None, hub=hub), "/api/v1/snapshot", "")
    assert status == 200 and body == hub.wait_newer(0, 1)[1]


def test_active_flows_uses_the_provider_and_caches_briefly() -> None:
    calls = []
    now = [0.0]

    def provider(n, by):
        calls.append((n, by))
        return [mkflow(i, end_reason=None) for i in range(min(n, 3))]

    ctx = ctx_for(None, active_flows=provider, mono=lambda: now[0])
    d = call(ctx, "/api/v1/flows/active", "limit=2&sort=packets")[1]
    assert d["sort"] == "packets" and d["limit"] == 2 and len(d["flows"]) == 2 and d["flows"][0]["end_reason"] is None
    for _ in range(10):
        call(ctx, "/api/v1/flows/active", "limit=2&sort=packets")
    assert calls == [(2, "packets")]  # 連打しても、フロー表の走査は 1 回
    call(ctx, "/api/v1/flows/active", "limit=3&sort=packets")  # 条件が違えば別
    now[0] = 1.5
    call(ctx, "/api/v1/flows/active", "limit=2&sort=packets")
    assert calls == [(2, "packets"), (3, "packets"), (2, "packets")]
    d = call(ctx, "/api/v1/flows/active")[1]  # 既定
    assert d["limit"] == 20 and d["sort"] == "bytes" and calls[-1] == (20, "bytes")


@pytest.mark.parametrize("query", ["limit=0", "limit=101", "sort=duration", "addr=1.1.1.1", "port=80"])
def test_active_flows_bad_parameters(query) -> None:
    assert err(ctx_for(None), "/api/v1/flows/active", query).status == 400


@pytest.mark.parametrize("path", ["/api/v1/status", "/api/v1/snapshot", "/api/v1/health", "/api/v1/storage", "/api/v1/runs"])
def test_endpoints_without_parameters_reject_unknown_ones(path) -> None:
    hub = SnapshotHub()
    hub.publish(lambda: {"time": "t", "health": {}})
    r = MemoryRepository()
    r.migrate()
    e = err(ctx_for(r, hub=hub), path, "x=1")
    assert e.status == 400


# ---------------------------------------------------------------- 変異テストで見つかった穴
def test_traffic_until_is_rounded_up_so_a_minute_starting_before_it_is_included() -> None:
    r = MemoryRepository()
    r.migrate()
    r.add_traffic([TrafficRow(0, mkcounters()), TrafficRow(60, mkcounters()), TrafficRow(120, mkcounters()), TrafficRow(180, mkcounters())])
    _, doc = call(ctx_for(r, now_ns=10_000 * NS), "/api/v1/traffic", "since=0&until=120.5")
    assert [p["start_s"] for p in doc["points"]] == [0, 60, 120]  # 120 秒に始まる分は、until(120.5)より前なので入る。180 は入らない


def test_events_default_window_is_24_hours() -> None:
    r = MemoryRepository()
    r.migrate()
    now = T0 + 100_000 * NS
    run = r.start_run(T0)
    r.insert_events(run, [HealthEvent(now - 5 * 3600 * NS, 1, "five_hours_ago", "m"), HealthEvent(now - 30 * 3600 * NS, 1, "too_old", "m")])
    codes = [e["code"] for e in call(ctx_for(r, now_ns=now), "/api/v1/events")[1]["events"]]
    assert codes == ["five_hours_ago"]
