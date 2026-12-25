"""GET /api/v1/tls(Step 20): DB があるとき / メモリだけのとき / 無効のとき、絞り込み、パラメータの検査、敵対的な文字列。実際の HTTP を通す。"""

from __future__ import annotations

import pytest
from api_helpers import Api
from storage_helpers import NS

from netsentinel.api import ApiContext, SnapshotHub
from netsentinel.core.models import TlsRow
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector

J1 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
J2 = "t12d0910h1_aaaaaaaaaaaa_bbbbbbbbbbbb"
ROWS = [
    TlsRow("10.0.0.5", J1, "a.example", "93.184.216.34", 10 * NS, 300 * NS, 40),
    TlsRow("10.0.0.5", J2, "old.example", "198.51.100.7", 20 * NS, 100 * NS, 2),
    TlsRow("10.0.0.6", J1, "a.example", "93.184.216.34", 30 * NS, 200 * NS, 5),
    TlsRow("10.0.0.6", J1, "<script>alert(1)</script>\x1b[2J", "203.0.113.9", 40 * NS, 150 * NS, 1),
]


@pytest.fixture(params=["memory", "sqlite"])
def db_api(request, tmp_path):
    repo = MemoryRepository() if request.param == "memory" else SqlRepository(SqliteConnector(tmp_path / "t.db"))
    repo.migrate()
    repo.upsert_tls(ROWS)
    with Api(ApiContext(hub=SnapshotHub(), repo=repo, detect_enabled=True)) as a:
        yield a
    repo.close()


def get(api, query=""):
    r = api.get("/api/v1/tls" + query)
    return r.status, r.json()


def test_lists_newest_first_with_a_ja4_summary(db_api) -> None:
    st, body = get(db_api)
    assert st == 200 and body["source"] == "db" and body["limit"] == 200
    assert [(r["host"], r["sni"]) for r in body["tls"]][:2] == [("10.0.0.5", "a.example"), ("10.0.0.6", "a.example")]
    assert set(body["tls"][0]) == {"host", "ja4", "sni", "dst", "first_ns", "last_ns", "count"}
    g = {x["ja4"]: x for x in body["ja4s"]}
    assert g[J1]["hosts"] == 2 and g[J1]["snis"] == 2 and g[J1]["connections"] == 46 and g[J1]["last_ns"] == 300 * NS
    assert g[J2]["hosts"] == 1 and [x["ja4"] for x in body["ja4s"]] == [J1, J2]  # 新しい順


def test_filters_and_limit(db_api) -> None:
    assert {r["host"] for r in get(db_api, "?ja4=" + J2)[1]["tls"]} == {"10.0.0.5"}
    assert {r["ja4"] for r in get(db_api, "?host=10.0.0.5")[1]["tls"]} == {J1, J2}
    assert [r["host"] for r in get(db_api, "?sni=A.Example")[1]["tls"]] == ["10.0.0.5", "10.0.0.6"]  # SNI は小文字で探す
    assert len(get(db_api, "?limit=1")[1]["tls"]) == 1 and get(db_api, "?host=10.9.9.9")[1] ["tls"] == []


def test_hostile_sni_is_returned_as_json_data_only(db_api) -> None:
    r = db_api.get("/api/v1/tls?host=10.0.0.6")
    assert r.status == 200 and r.headers["content-type"].startswith("application/json") and r.headers.get("x-content-type-options") == "nosniff"
    assert "<script>alert(1)</script>\x1b[2J" in {x["sni"] for x in r.json()["tls"]}


@pytest.mark.parametrize("query", ["?ja4=nope", "?ja4=" + "x" * 80, "?host=not-an-ip", "?limit=0", "?limit=2001", "?bogus=1", "?sni=", "?sni=" + "a" * 254,
                                   "?sni=%00", "?host=10.0.0.5&host=10.0.0.6", "?sni=caf%C3%A9"])
def test_bad_parameters_are_400(db_api, query) -> None:
    assert get(db_api, query)[0] == 400


def test_sql_metacharacters_in_sni_are_only_data(db_api) -> None:
    st, body = get(db_api, "?sni=%27%20OR%20%271%27%3D%271")
    assert st == 200 and body["tls"] == []


def test_memory_fallback_without_a_database_and_disabled_without_detection() -> None:
    mem = lambda n, h, j, s: ROWS[:n]  # noqa: E731
    with Api(ApiContext(hub=SnapshotHub(), detect_enabled=True, recent_tls=mem)) as api:
        st, body = get(api, "?limit=2")
        assert st == 200 and body["source"] == "memory" and len(body["tls"]) == 2
    with Api(ApiContext(hub=SnapshotHub(), detect_enabled=False)) as api:
        st, body = get(api)
        assert st == 404 and body["error"]["code"] == "detect_disabled"


def test_requires_the_token(db_api) -> None:
    assert db_api.get("/api/v1/tls", auth=False).status == 401
    assert db_api.get("/api/v1/tls?bogus=1", auth=False).status == 401
