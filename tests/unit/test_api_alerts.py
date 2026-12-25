"""GET /api/v1/alerts: DB があるとき / メモリだけのとき / 無効のとき、パラメータの検査。実際の HTTP を通す。"""

from __future__ import annotations

import pytest
from api_helpers import Api
from storage_helpers import NS

from netsentinel.api import ApiContext, SnapshotHub
from netsentinel.core.models import Alert, Confidence, Severity
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector

NOW = 1_800_000_000 * NS


def mk(i: int, *, detector="dns", sev=Severity.MEDIUM, src="10.0.0.5", dst="10.0.0.1", message=None) -> Alert:
    return Alert(NOW - i * 60 * NS, detector, "k", sev, src, dst, message or f"m{i}", {"i": i},
                 confidence=Confidence.HIGH if i == 1 else Confidence.MEDIUM, subject="evil.example" if i == 1 else "")


ALERTS = [mk(1, detector="port_scan", sev=Severity.HIGH, src="203.0.113.9", dst="10.0.0.2"), mk(2), mk(3, sev=Severity.LOW, src="10.0.0.6"),
          mk(30, detector="beacon", dst="198.51.100.2"), mk(2000, detector="bad_ip", sev=Severity.HIGH, message="<script>alert(1)</script>\x1b[2J")]


def repo_with_alerts(kind: str, tmp_path):
    repo = MemoryRepository() if kind == "memory" else SqlRepository(SqliteConnector(tmp_path / "a.db"))
    repo.migrate()
    run = repo.start_run(NOW - 10**15)
    repo.insert_alerts(run, ALERTS)
    return repo


@pytest.fixture(params=["memory", "sqlite"])
def db_api(request, tmp_path):
    repo = repo_with_alerts(request.param, tmp_path)
    ctx = ApiContext(hub=SnapshotHub(), repo=repo, clock_ns=lambda: NOW, detect_enabled=True)
    with Api(ctx) as a:
        yield a
    repo.close()


def get(api, query=""):
    r = api.get("/api/v1/alerts" + query)
    return r.status, r.json()


def test_default_is_the_last_24_hours_newest_first_from_the_db(db_api) -> None:
    st, body = get(db_api)
    assert st == 200 and body["source"] == "db" and body["limit"] == 100
    assert [a["message"] for a in body["alerts"]] == ["m1", "m2", "m3", "m30"]  # 2000 分前(24 時間より前)は入らない
    a = body["alerts"][0]
    assert set(a) >= {"ts_ns", "detector", "kind", "severity", "severity_name", "src", "dst", "message", "details"} and a["severity_name"] == "HIGH"
    assert (a["confidence"], a["confidence_name"], a["subject"]) == (3, "HIGH", "evil.example")  # 信頼度・対象も DB を通って届く
    assert (body["alerts"][1]["confidence_name"], body["alerts"][1]["subject"]) == ("MEDIUM", "")


def test_filters_and_limit(db_api) -> None:
    assert [a["detector"] for a in get(db_api, "?detector=port_scan")[1]["alerts"]] == ["port_scan"]
    assert [a["message"] for a in get(db_api, "?min_severity=3")[1]["alerts"]] == ["m1"]
    assert [a["message"] for a in get(db_api, "?addr=10.0.0.6")[1]["alerts"]] == ["m3"]
    assert [a["message"] for a in get(db_api, "?addr=198.51.100.2&since=1d")[1]["alerts"]] == ["m30"]
    assert [a["message"] for a in get(db_api, "?limit=2")[1]["alerts"]] == ["m1", "m2"]
    assert len(get(db_api, "?since=3d")[1]["alerts"]) == 5
    assert get(db_api, "?since=30m&detector=dns")[1]["alerts"][0]["message"] == "m2"


def test_hostile_text_is_returned_as_json_data_only(db_api) -> None:
    r = db_api.get("/api/v1/alerts?since=3d&detector=bad_ip")
    assert r.status == 200 and r.headers["content-type"].startswith("application/json") and r.headers.get("x-content-type-options") == "nosniff"
    assert r.json()["alerts"][0]["message"] == "<script>alert(1)</script>\x1b[2J"


@pytest.mark.parametrize("query", [
    "?limit=0", "?limit=1001", "?limit=-1", "?limit=abc", "?limit=1.5", "?limit=",
    "?min_severity=4", "?min_severity=x", "?detector=evil", "?detector=dns%27%20OR%201=1", "?detector=",
    "?addr=999.1.1.1", "?addr=10.0.0.%25", "?addr=", "?since=garbage", "?since=",
    "?bogus=1", "?limit=1&limit=2", "?token=abc",
])
def test_bad_parameters_are_400_and_never_reach_the_database(db_api, query) -> None:
    r = db_api.get("/api/v1/alerts" + query)
    assert r.status == 400 and r.json()["error"]["code"] == "bad_request"


def test_only_get_is_allowed(db_api) -> None:
    for m in ("POST", "PUT", "DELETE"):
        assert db_api.get("/api/v1/alerts", method=m, body=b"x" if m != "DELETE" else None).status in (405, 400)


def test_memory_ring_is_used_when_there_is_no_database() -> None:
    ring = sorted(ALERTS, key=lambda a: -a.ts_ns)
    ctx = ApiContext(hub=SnapshotHub(), repo=None, clock_ns=lambda: NOW, detect_enabled=True, recent_alerts=lambda n: ring[:n])
    with Api(ctx) as api:
        st, body = get(api)
        assert st == 200 and body["source"] == "memory" and [a["message"] for a in body["alerts"]] == ["m1", "m2", "m3", "m30"]
        assert [a["message"] for a in get(api, "?min_severity=3&since=3d")[1]["alerts"]] == ["m1", "<script>alert(1)</script>\x1b[2J"]
        assert [a["message"] for a in get(api, "?addr=203.0.113.9")[1]["alerts"]] == ["m1"]
        assert len(get(api, "?since=3d&limit=2")[1]["alerts"]) == 2
        assert get(api, "?limit=0")[0] == 400


def test_disabled_detection_without_a_database_is_404_with_a_reason() -> None:
    with Api(ApiContext(hub=SnapshotHub(), detect_enabled=False)) as api:
        st, body = get(api)
        assert st == 404 and body["error"]["code"] == "detect_disabled" and "[detect]" in body["error"]["message"]


def test_a_database_without_detection_still_serves_history() -> None:
    repo = MemoryRepository()
    repo.migrate()
    repo.insert_alerts(repo.start_run(1), [mk(1)])
    with Api(ApiContext(hub=SnapshotHub(), repo=repo, clock_ns=lambda: NOW, detect_enabled=False)) as api:
        st, body = get(api)
        assert st == 200 and body["source"] == "db" and len(body["alerts"]) == 1


def test_requires_the_token(db_api) -> None:
    assert db_api.get("/api/v1/alerts", auth=False).status == 401
    assert db_api.get("/api/v1/alerts?bogus=1", auth=False).status == 401  # 認証が先


def test_storage_endpoint_reports_the_alert_count(db_api) -> None:
    r = db_api.get("/api/v1/storage")
    assert r.status == 200 and r.json()["alerts"] == 5
