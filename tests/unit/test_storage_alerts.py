"""アラートの保存(Repository 契約): メモリ / SQLite / PostgreSQL(あるときだけ)で同じ結果になること。"""

from __future__ import annotations

import pytest
from storage_helpers import KINDS, NS, T0, make_repo, mkflow

from netsentinel.core.errors import StorageError
from netsentinel.core.models import Alert, Confidence, HealthEvent, Severity


@pytest.fixture(params=KINDS)
def repo(request, tmp_path):
    r = make_repo(request.param, tmp_path)
    r.migrate()
    yield r
    r.close()


@pytest.fixture
def run(repo) -> int:
    return repo.start_run(T0, "eth0", {})


def mk(i: int = 0, *, detector="port_scan", kind="vertical", sev=Severity.MEDIUM, src="203.0.113.9", dst="10.0.0.2", **kw) -> Alert:
    return Alert(T0 + i * NS, detector, kind, sev, src, dst, kw.pop("message", f"msg{i}"), kw.pop("details", {"n": i}), **kw)


def test_roundtrip_is_exact_including_details_and_unicode(repo, run) -> None:
    a = mk(1, message="日本語 ✓ \u0000?", details={"ports": [1, 2, 3], "名前": "値", "nested": {"a": None, "b": 1.5}, "t": True})
    assert repo.insert_alerts(run, [a]) == 1
    [got] = repo.query_alerts()
    assert got.run_id == run and got.severity is Severity.MEDIUM and isinstance(got.severity, Severity)
    assert (got.ts_ns, got.detector, got.kind, got.src, got.dst) == (a.ts_ns, a.detector, a.kind, a.src, a.dst)
    assert got.message == "日本語 ✓ \\x00?" and got.details == a.details  # TEXT の列の NUL は、どの DB でも見える表記にする(JSON の中は元のまま)


def test_confidence_and_subject_roundtrip_and_default(repo, run) -> None:
    repo.insert_alerts(run, [mk(1, confidence=Confidence.HIGH, subject="例え.example.com"), mk(2)])
    got = {a.ts_ns: a for a in repo.query_alerts()}
    hi, dflt = got[T0 + NS], got[T0 + 2 * NS]
    assert hi.confidence is Confidence.HIGH and isinstance(hi.confidence, Confidence) and hi.subject == "例え.example.com"
    assert dflt.confidence is Confidence.MEDIUM and dflt.subject == ""
    assert hi.to_dict()["confidence_name"] == "HIGH"


def test_v3_database_upgrades_to_v4_keeping_old_alerts(tmp_path) -> None:
    """v3 までの DB(信頼度・対象の列が無い)を開いて migrate すると、古い行は「中」「対象なし」で読め、新しい行も入る。"""
    import sqlite3

    from netsentinel.storage import SqlRepository, SqliteConnector
    from netsentinel.storage.schema import MIGRATIONS, SQLITE

    path = tmp_path / "old.db"
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_ns BIGINT NOT NULL)")
    for m in MIGRATIONS[:3]:
        for st in m.statements(SQLITE):
            c.execute(st)
        c.execute("INSERT INTO schema_migrations VALUES (?, ?, ?, 0)", (m.version, m.name, m.checksum(SQLITE)))
    c.close()
    r = SqlRepository(SqliteConnector(path))
    assert r.schema_version() == 3 and r.migrate() == [4, 5, 6, 7]
    run = r.start_run(T0, "eth0", {})
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("INSERT INTO alerts (run_id, ts_ns, detector, kind, severity, src, dst, message, details) VALUES (?, 5, 'd', 'k', 2, 's', 'x', 'm', '{}')", (run,))
    conn.close()
    r.insert_alerts(run, [mk(1, confidence=Confidence.LOW, subject="s")])
    old, new = sorted(r.query_alerts(), key=lambda a: a.ts_ns)
    assert (old.confidence, old.subject) == (Confidence.MEDIUM, "") and (new.confidence, new.subject) == (Confidence.LOW, "s")
    r.close()


def test_empty_batch_is_a_noop_and_unknown_run_fails(repo, run) -> None:
    assert repo.insert_alerts(run, []) == 0 and repo.query_alerts() == []
    with pytest.raises(StorageError):
        repo.insert_alerts(99999, [mk()])
    assert repo.query_alerts() == []  # 失敗したら 1 件も入らない


def test_order_is_newest_first_with_ties_broken_by_insertion_and_limit(repo, run) -> None:
    repo.insert_alerts(run, [mk(2, message="a"), mk(1), mk(2, message="b"), mk(3)])
    got = repo.query_alerts()
    assert [(a.ts_ns - T0) // NS for a in got] == [3, 2, 2, 1]
    assert [a.message for a in got[1:3]] == ["b", "a"]  # 同時刻は後から入れた方が先
    assert [a.message for a in repo.query_alerts(limit=2)] == ["msg3", "b"]
    assert repo.query_alerts(limit=0) == []


def test_since_is_inclusive(repo, run) -> None:
    repo.insert_alerts(run, [mk(1), mk(2), mk(3)])
    assert [(a.ts_ns - T0) // NS for a in repo.query_alerts(since_ns=T0 + 2 * NS)] == [3, 2]
    assert repo.query_alerts(since_ns=T0 + 3 * NS + 1) == []


def test_filters_detector_severity_and_address_and_their_combination(repo, run) -> None:
    repo.insert_alerts(run, [
        mk(1, detector="port_scan", sev=Severity.LOW, src="1.1.1.1", dst="10.0.0.2"),
        mk(2, detector="dns", sev=Severity.HIGH, src="10.0.0.15", dst="10.0.0.1"),
        mk(3, detector="dns", sev=Severity.MEDIUM, src="10.0.0.16", dst="2001:db8::1"),
        mk(4, detector="syn_flood", sev=Severity.HIGH, src="", dst="10.0.0.3"),
    ])
    q = repo.query_alerts
    assert [a.detector for a in q(detector="dns")] == ["dns", "dns"]
    assert [int(a.severity) for a in q(min_severity=3)] == [3, 3]
    assert len(q(min_severity=0)) == 4 and q(min_severity=4) == []
    assert [a.dst for a in q(addr="10.0.0.1")] == ["10.0.0.1"]  # 文字列の部分一致ではない(10.0.0.15 は含まない)
    assert [a.src for a in q(addr="10.0.0.15")] == ["10.0.0.15"]
    assert [a.dst for a in q(addr="2001:DB8:0:0:0:0:0:1")] == ["2001:db8::1"]  # 表記ゆれは正規化
    assert [a.detector for a in q(addr="10.0.0.3")] == ["syn_flood"]  # 送信元が空でも相手側で見つかる
    assert [a.kind for a in q(detector="dns", min_severity=3, addr="10.0.0.1")] == ["vertical"]
    assert q(detector="nonexistent") == []


def test_bad_address_is_rejected_not_interpreted(repo, run) -> None:
    repo.insert_alerts(run, [mk()])
    for bad in ("1.1.1.1' OR '1'='1", "not-an-ip", "10.0.0", "%"):
        with pytest.raises(ValueError):
            repo.query_alerts(addr=bad)


def test_sql_injection_in_detector_filter_and_stored_text_is_inert(repo, run) -> None:
    evil = "x'); DROP TABLE alerts;--"
    repo.insert_alerts(run, [mk(1, message=evil, details={"k": evil}), mk(2, detector="dns")])
    assert repo.query_alerts(detector="dns' OR '1'='1") == []
    assert [a.message for a in repo.query_alerts(detector="port_scan")] == [evil]
    assert repo.counts().alerts == 2


def test_counts_include_alerts(repo, run) -> None:
    assert repo.counts().alerts == 0
    repo.insert_alerts(run, [mk(i) for i in range(5)])
    assert repo.counts().alerts == 5


def test_purge_alerts_boundary_oldest_first_and_batching(repo, run) -> None:
    repo.insert_alerts(run, [mk(i) for i in range(5)])
    cutoff = T0 + 3 * NS
    assert repo.purge_batch("alerts", cutoff, 2) == 2
    assert repo.purge_batch("alerts", cutoff, 100) == 1  # ts < cutoff のみ(ちょうどは残す)
    assert repo.purge_batch("alerts", cutoff, 100) == 0
    assert [(a.ts_ns - T0) // NS for a in repo.query_alerts()] == [4, 3]


def test_purge_alerts_does_not_touch_other_kinds(repo, run) -> None:
    repo.insert_flows(run, [mkflow(0)])
    repo.insert_events(run, [HealthEvent(1, 1, "c", "m")])
    repo.insert_alerts(run, [mk(0)])
    assert repo.purge_batch("alerts", 2 * T0, 100) == 1
    c = repo.counts()
    assert (c.flows, c.events, c.alerts) == (1, 1, 0)


def test_a_run_with_alerts_is_not_purged_until_the_alerts_go(repo) -> None:
    r = repo.start_run(1)
    repo.end_run(r, 10, "stopped")
    repo.insert_alerts(r, [mk(0)])
    assert repo.purge_batch("runs", 1000, 10) == 0  # アラートが参照している
    assert repo.purge_batch("alerts", 2 * T0, 10) == 1
    assert repo.purge_batch("runs", 1000, 10) == 1


def test_closed_repository_refuses_alert_calls(repo, run) -> None:
    repo.close()
    with pytest.raises(StorageError):
        repo.insert_alerts(run, [mk()])
    with pytest.raises(StorageError):
        repo.query_alerts()
