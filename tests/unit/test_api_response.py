"""GET /api/v1/response/actions と /audit: 読み取り専用であること、パラメータの検査、敵対的な文字列、無効のとき。実際の HTTP を通す。"""

from __future__ import annotations

import pytest
from api_helpers import Api
from response_helpers import NS

from netsentinel.api import ApiContext, SnapshotHub
from netsentinel.core.models import ActionRecord, AuditEntry
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector

NOW = 1_800_000_000 * NS
EVIL = "<script>alert(1)</script>\x1b[2J‮"


def act(i, status="pending", addr=None, **kw):
    return ActionRecord(0, NOW - i * 60 * NS, NOW - i * 60 * NS, status, "in", addr or f"203.0.113.{i + 1}", 60, reason=kw.pop("reason", f"r{i}"), **kw)


def filled(kind, tmp_path):
    repo = MemoryRepository() if kind == "memory" else SqlRepository(SqliteConnector(tmp_path / "a.db"))
    repo.migrate()
    ids = [repo.insert_action(a) for a in (act(1), act(2, "applied"), act(3, "failed", reason=EVIL, error=EVIL), act(60 * 24 * 10, "removed", addr="203.0.113.99"))]
    for i, aid in enumerate(ids):
        repo.add_audit(AuditEntry(NOW - i * 60 * NS, "proposed", aid, "auto", {"msg": EVIL}))
    return repo


@pytest.fixture(params=["memory", "sqlite"])
def api(request, tmp_path):
    repo = filled(request.param, tmp_path)
    ctx = ApiContext(hub=SnapshotHub(), repo=repo, response_repo=repo, clock_ns=lambda: NOW)
    with Api(ctx) as a:
        yield a
    repo.close()


def get(a, path, q=""):
    r = a.get(f"/api/v1/response/{path}{q}")
    return r.status, r.json()


def test_default_is_the_last_7_days_newest_first(api) -> None:
    st, body = get(api, "actions")
    assert st == 200 and [a["reason"] for a in body["actions"]][:2] == ["r1", "r2"] and len(body["actions"]) == 3  # 10 日前は入らない
    assert set(body["actions"][0]) >= {"id", "status", "direction", "addr", "ttl_s", "expires_ns", "reason", "actor", "error", "detector"}


def test_filters(api) -> None:
    assert [a["status"] for a in get(api, "actions", "?status=applied")[1]["actions"]] == ["applied"]
    assert [a["addr"] for a in get(api, "actions", "?addr=203.0.113.2")[1]["actions"]] == ["203.0.113.2"]
    assert len(get(api, "actions", "?limit=1")[1]["actions"]) == 1 and len(get(api, "actions", "?since=30d")[1]["actions"]) == 4


@pytest.mark.parametrize("q", ["?status=bogus", "?limit=0", "?limit=1001", "?addr=nope", "?since=yesterday", "?x=1", "?status=applied&status=failed"])
def test_bad_parameters_are_400(api, q) -> None:
    assert get(api, "actions", q)[0] == 400


def test_audit(api) -> None:
    st, body = get(api, "audit")
    assert st == 200 and len(body["audit"]) == 4 and body["audit"][0]["event"] == "proposed"
    assert len(get(api, "audit", "?action_id=1")[1]["audit"]) == 1 and get(api, "audit", "?action_id=-1")[0] == 400


def test_hostile_strings_pass_through_as_data_only(api) -> None:
    r = api.get("/api/v1/response/actions?status=failed")
    assert r.status == 200 and r.headers["content-type"].startswith("application/json") and r.headers.get("x-content-type-options") == "nosniff"
    assert r.json()["actions"][0]["reason"] == EVIL  # そのままデータとして返る。表示側(UI・CLI)が無害化する


def test_the_api_is_read_only_there_is_no_way_to_approve_or_block(api) -> None:
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert api.get("/api/v1/response/actions", method=method, body=b"{}").status in (404, 405)
    assert api.get("/api/v1/response/approve").status == 404 and api.get("/api/v1/response/block?addr=1.2.3.4").status == 404


def test_disabled_response_is_404_with_a_code() -> None:
    with Api(ApiContext(hub=SnapshotHub())) as a:
        r = a.get("/api/v1/response/actions")
        assert r.status == 404 and r.json()["error"]["code"] == "response_disabled"
        assert a.get("/api/v1/response/audit").status == 404


def test_requires_the_token() -> None:
    with Api(ApiContext(hub=SnapshotHub(), response_repo=MemoryRepository())) as a:
        assert a.get("/api/v1/response/actions", auth=False).status == 401
