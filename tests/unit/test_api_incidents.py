"""GET /api/v1/{incidents,hosts,host,new,suppressions} と、/alerts の検索(Step 22)。読み取りだけ。実際の HTTP を通す。"""

from __future__ import annotations

import pytest
from api_helpers import Api
from storage_helpers import NS, T0

from netsentinel.api import ApiContext, SnapshotHub
from netsentinel.core.models import Alert, Confidence, HostHourRow, SeenRow, Severity, Suppression, TlsRow
from netsentinel.detect import CorrelateConfig, DetectConfig
from netsentinel.service.analysis import build_analysis
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector

NOW = T0 + 7200 * NS
H = "10.0.0.5"


def al(t: float, det="beacon", kind="tcp", sev=Severity.MEDIUM, src=H, dst="198.51.100.7", msg=None, **kw) -> Alert:
    return Alert(T0 + int(t * NS), det, kind, sev, src, dst, msg or f"{det}/{kind}", {}, **kw)


ALERTS = [
    al(0, "port_scan", "vertical", Severity.MEDIUM),
    al(120, "bad_name", "bad_sni", Severity.HIGH, dst="203.0.113.1", confidence=Confidence.HIGH, subject="evil.example"),
    al(600, "beacon", "tcp"),
    al(660, "beacon", "tcp", dst="203.0.113.2"),
    al(100, "fanout", "wide", Severity.LOW, src="10.0.0.6", msg="<script>alert(1)</script>\x1b[2J"),
    al(50, "port_scan", "vertical", Severity.MEDIUM, src="203.0.113.99", dst="10.0.0.7"),
]


def make_repo(kind, tmp_path):
    repo = MemoryRepository() if kind == "memory" else SqlRepository(SqliteConnector(tmp_path / "t.db"))
    repo.migrate()
    run = repo.start_run(T0, "eth0", {})
    repo.insert_alerts(run, ALERTS)
    repo.upsert_seen([SeenRow(H, "host", "", T0 + 10 * NS, T0 + 20 * NS), SeenRow(H, "peer", "203.0.113.1", T0 + 120 * NS, T0 + 600 * NS),
                      SeenRow(H, "peer", "198.51.100.7", T0 - 20_000 * NS, T0 + 600 * NS), SeenRow("10.0.0.6", "name", "x.example", T0 + 5 * NS, T0 + 5 * NS)])
    repo.upsert_host_hours([HostHourRow(H, T0 // NS // 3600 * 3600, 5000, 3), HostHourRow("10.0.0.6", T0 // NS // 3600 * 3600, 1, 1)])
    repo.upsert_tls([TlsRow(H, "t13d1516h2_8daaf6152771_e5627efa2ab1", "evil.example", "203.0.113.1", T0 + 120 * NS, T0 + 600 * NS, 3)])
    return repo


@pytest.fixture(params=["memory", "sqlite"])
def api(request, tmp_path):
    repo = make_repo(request.param, tmp_path)
    ctx = ApiContext(hub=SnapshotHub(), repo=repo, detect_enabled=True, clock_ns=lambda: NOW, analysis=build_analysis(DetectConfig()))
    with Api(ctx) as a:
        a.repo = repo
        yield a
    repo.close()


def get(api, path, query=""):
    r = api.get(path + query)
    return r.status, r.json()


def test_incidents_group_by_host_with_stages(api) -> None:
    st, body = get(api, "/api/v1/incidents")
    assert st == 200 and body["source"] == "db" and body["total"] == 3
    inc = {i["host"]: i for i in body["incidents"]}
    assert set(inc) == {H, "10.0.0.6", "10.0.0.7"}  # 外部からの探索は、探された内部ホスト(10.0.0.7)の incident
    i = inc[H]
    assert i["count"] == 4 and i["max_severity"] == 3 and [s["stage"] for s in i["stages"]] == ["scan", "contact", "control"]
    assert i["peers"][0] in ("198.51.100.7", "203.0.113.1", "203.0.113.2") and "alerts" not in i
    assert inc["10.0.0.7"]["peers"] == ["203.0.113.99"]
    assert body["incidents"][0]["host"] == H  # 新しい検知がある順(end_ns の降順)


def test_incidents_filters_and_alert_detail(api) -> None:
    st, body = get(api, "/api/v1/incidents", f"?addr={H}&alerts=1")
    [i] = body["incidents"]
    assert [a["detector"] for a in i["alerts"]] == ["port_scan", "bad_name", "beacon", "beacon"] and i["alerts_truncated"] is False
    assert get(api, "/api/v1/incidents", "?min_severity=3")[1]["total"] == 1
    assert get(api, "/api/v1/incidents", "?limit=1")[1]["incidents"].__len__() == 1
    assert get(api, "/api/v1/incidents", "?since=30m")[1]["total"] == 0  # 範囲より古いものは入らない


def test_hosts_are_ranked_with_a_readable_breakdown(api) -> None:
    st, body = get(api, "/api/v1/hosts", "?since=3h")
    assert st == 200 and [h["host"] for h in body["hosts"]][0] == H and body["total"] == 3
    top = body["hosts"][0]
    assert top["incidents"] == 1 and top["count"] == 4
    dets = {p["detector"]: p for p in top["breakdown"]}
    assert set(dets) == {"port_scan", "bad_name", "beacon"} and dets["beacon"]["count"] == 2 and dets["beacon"]["kinds"] == ["tcp"]
    assert abs(top["score"] - sum(p["points"] for p in top["breakdown"])) < 0.02
    assert [p["points"] for p in top["breakdown"]] == sorted((p["points"] for p in top["breakdown"]), reverse=True)
    assert "確率ではなく" in body["scoring"]["note"] and body["scoring"]["detector_cap"] == 12.0
    assert [h["score"] for h in body["hosts"]] == sorted((h["score"] for h in body["hosts"]), reverse=True)


def test_host_detail_has_activity_new_peers_tls_and_risk(api) -> None:
    st, body = get(api, "/api/v1/host", f"?addr={H}&since=3h")
    assert st == 200 and body["host"] == H and body["risk"]["host"] == H and len(body["incidents"]) == 1
    assert body["incidents"][0]["alerts"][0]["detector"] == "port_scan"
    hour = T0 // NS // 3600 * 3600
    act = {a["hour_s"]: a for a in body["activity"]}
    assert act[hour]["alerts"] >= 1 and act[hour]["ext_out"] == 5000 and act[hour]["peers"] == 3
    assert {(r["kind"], r["value"]) for r in body["new_seen"]} == {("peer", "203.0.113.1")}  # 古い相手(since より前に初めて見た)・host の行は入らない
    assert [r["sni"] for r in body["tls"]] == ["evil.example"]
    assert get(api, "/api/v1/host", "")[0] == 400  # addr は必須
    assert get(api, "/api/v1/host", "?addr=10.9.9.9")[1]["risk"] is None


def test_new_lists_first_seen_entries_newest_first(api) -> None:
    st, body = get(api, "/api/v1/new", "?since=3h&kind=peer")
    assert st == 200 and [r["value"] for r in body["new"]] == ["203.0.113.1"] and "peer" in body["kinds"]
    rows = get(api, "/api/v1/new", "?since=3h")[1]["new"]
    assert [r["first_ns"] for r in rows] == sorted((r["first_ns"] for r in rows), reverse=True)
    assert {r["host"] for r in get(api, "/api/v1/new", "?since=3h&host=10.0.0.6")[1]["new"]} == {"10.0.0.6"}
    assert get(api, "/api/v1/new", "?kind=nope")[0] == 400


def test_alert_search_filters(api) -> None:
    ids = lambda q: sorted(a["detector"] + "/" + a["kind"] for a in get(api, "/api/v1/alerts", q)[1]["alerts"])  # noqa: E731
    assert ids("?since=3h&kind=bad_sni") == ["bad_name/bad_sni"]
    assert ids("?since=3h&text=EVIL") == ["bad_name/bad_sni"]  # subject も探す。大文字小文字は区別しない
    assert ids("?since=3h&text=script") == ["fanout/wide"]
    assert ids("?since=3h&addr=10.0.0.7") == ["port_scan/vertical"]
    assert get(api, "/api/v1/alerts", "?text=" + "x" * 65)[0] == 400
    assert get(api, "/api/v1/alerts", "?kind=a%20b")[0] == 400


def test_suppressed_alerts_drop_out_of_ranking_but_stay_stored(api) -> None:
    api.repo.add_suppression(Suppression(0, NOW - 60 * NS, NOW + 3600 * NS, "beacon", src=H, actor="cli:t", reason="NTP"))
    st, body = get(api, "/api/v1/hosts", "?since=3h")
    top = [h for h in body["hosts"] if h["host"] == H][0]
    assert body["hidden_by_suppression"] == 2 and "beacon" not in {p["detector"] for p in top["breakdown"]} and top["count"] == 2
    assert get(api, "/api/v1/incidents", "?since=3h")[1]["hidden_by_suppression"] == 2
    assert len(get(api, "/api/v1/alerts", "?since=3h&detector=beacon")[1]["alerts"]) == 2  # 保存したものは、検索でそのまま見える
    sup = get(api, "/api/v1/suppressions")[1]["suppressions"]
    assert len(sup) == 1 and sup[0]["detector"] == "beacon" and sup[0]["active"] is True and sup[0]["reason"] == "NTP"
    assert get(api, "/api/v1/suppressions", "?all=1")[1]["suppressions"][0]["id"] == sup[0]["id"]


def test_api_is_read_only_for_new_endpoints(api) -> None:
    for path in ("incidents", "hosts", "host?addr=10.0.0.5", "new", "suppressions"):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            assert api.get("/api/v1/" + path, method=method, body=b"{}").status in (404, 405), (path, method)
    assert len(api.repo.query_suppressions(NOW)) == 0


def test_hostile_strings_are_json_data_only(api) -> None:
    r = api.get("/api/v1/incidents?since=3h&addr=10.0.0.6&alerts=1")
    assert r.status == 200 and r.headers["content-type"].startswith("application/json") and r.headers.get("x-content-type-options") == "nosniff"
    assert "<script>alert(1)</script>\x1b[2J" in {a["message"] for i in r.json()["incidents"] for a in i["alerts"]}


def test_unknown_and_duplicate_params_are_refused(api) -> None:
    for path in ("incidents?x=1", "hosts?limit=0", "hosts?limit=201", "incidents?since=3h&since=1h", "host?addr=nope", "new?limit=501", "suppressions?all=2"):
        assert api.get("/api/v1/" + path).status == 400, path


def test_memory_only_mode_uses_recent_alerts_and_history_endpoints_need_storage() -> None:
    ctx = ApiContext(hub=SnapshotHub(), detect_enabled=True, clock_ns=lambda: NOW, recent_alerts=lambda n: list(reversed(ALERTS))[:n],
                     analysis=build_analysis(DetectConfig(correlate=CorrelateConfig(window_s=60.0))))
    with Api(ctx) as a:
        st, body = get(a, "/api/v1/incidents", "?since=3h")
        assert st == 200 and body["source"] == "memory" and body["total"] >= 4  # window が短いので、分かれる
        assert get(a, "/api/v1/hosts", "?since=3h")[1]["hosts"][0]["host"] == H
        assert get(a, "/api/v1/new")[0] == 404 and get(a, "/api/v1/suppressions")[0] == 404
        assert get(a, "/api/v1/host", f"?addr={H}&since=3h")[1]["new_seen"] == []


def test_disabled_detection_and_storage_is_404() -> None:
    with Api(ApiContext(hub=SnapshotHub(), clock_ns=lambda: NOW, detect_enabled=False)) as a:
        assert get(a, "/api/v1/incidents")[0] == 404 and get(a, "/api/v1/hosts")[0] == 404
