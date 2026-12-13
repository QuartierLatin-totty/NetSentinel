"""対応の記録・監査の保存(Repository 契約): メモリ / SQLite / PostgreSQL(あるときだけ)で同じ結果になること。"""

from __future__ import annotations

import random

import pytest
from storage_helpers import KINDS, NS, T0, make_repo

from netsentinel.core.models import ACTION_STATUSES, ALLOWED_TRANSITIONS, TERMINAL_STATUSES, ActionRecord, AuditEntry
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector


@pytest.fixture(params=KINDS)
def repo(request, tmp_path):
    r = make_repo(request.param, tmp_path)
    r.migrate()
    yield r
    r.close()


def act(i: int = 0, status: str = "pending", addr: str | None = None, **kw) -> ActionRecord:
    base = dict(id=0, created_ns=T0 + i * NS, updated_ns=T0 + i * NS, status=status, direction="in", addr=addr or f"203.0.113.{i + 1}", ttl_s=60)
    base.update(kw)
    return ActionRecord(**base)


def test_insert_get_roundtrip_is_exact(repo) -> None:
    a = act(1, reason="日本語 ✓", detector="port_scan", kind="vertical", severity=3, alert_ts_ns=T0 + 5, source="alert", actor="auto", error="e")
    aid = repo.insert_action(a)
    got = repo.get_action(aid)
    assert got.id == aid and got.to_dict() == {**a.to_dict(), "id": aid}
    assert repo.get_action(aid + 100) is None
    v6 = repo.insert_action(act(2, addr="2001:db8::1", direction="out", status="applied", expires_ns=T0 + 99 * NS))
    assert repo.get_action(v6).expires_ns == T0 + 99 * NS and repo.counts().actions == 2


def test_query_filters_order_and_limit(repo) -> None:
    ids = [repo.insert_action(act(i, status=("pending" if i % 2 else "applied"))) for i in range(6)]
    assert [a.id for a in repo.query_actions()] == ids[::-1]  # 新しい順
    assert [a.id for a in repo.query_actions(["pending"])] == [ids[5], ids[3], ids[1]]
    assert [a.id for a in repo.query_actions(["pending", "applied"], limit=2)] == [ids[5], ids[4]]
    assert [a.id for a in repo.query_actions(since_ns=T0 + 4 * NS)] == [ids[5], ids[4]]
    assert [a.id for a in repo.query_actions(addr="203.0.113.3")] == [ids[2]]
    assert repo.query_actions(["failed"]) == [] and repo.query_actions([]) == []


def test_same_timestamp_ties_break_by_id(repo) -> None:
    a, b = repo.insert_action(act(0, addr="203.0.113.1")), repo.insert_action(act(0, addr="203.0.113.2"))
    assert [x.id for x in repo.query_actions()] == [b, a]


def test_update_is_compare_and_set(repo) -> None:
    aid = repo.insert_action(act(0))
    assert repo.update_action(aid, ["pending"], "approved", T0 + NS, actor="cli:me") is True
    assert repo.update_action(aid, ["pending"], "approved", T0 + 2 * NS) is False  # もう pending ではない
    got = repo.get_action(aid)
    assert (got.status, got.actor, got.updated_ns, got.created_ns) == ("approved", "cli:me", T0 + NS, T0)
    assert repo.update_action(aid, ["approved", "failed"], "applied", T0 + 3 * NS, expires_ns=T0 + 99 * NS, error="") is True
    assert repo.get_action(aid).expires_ns == T0 + 99 * NS
    assert repo.update_action(aid + 50, ["pending"], "approved", T0) is False
    assert repo.update_action(aid, [], "removing", T0) is False


def test_only_whitelisted_fields_can_be_updated_and_transitions_are_enforced(repo) -> None:
    aid = repo.insert_action(act(0))
    for bad in ({"addr": "1.1.1.1"}, {"direction": "out"}, {"id": 5}, {"created_ns": 1}, {"nope": 1}):
        with pytest.raises(ValueError):
            repo.update_action(aid, ["pending"], "approved", T0, **bad)
    with pytest.raises(ValueError):
        repo.update_action(aid, ["pending"], "applied", T0)  # pending → applied は、承認を飛ばす遷移
    with pytest.raises(ValueError):
        repo.update_action(aid, ["pending"], "bogus", T0)
    with pytest.raises(ValueError):
        repo.update_action(aid, ["removed"], "pending", T0)
    assert repo.get_action(aid).status == "pending" and repo.get_action(aid).addr == "203.0.113.1"


def test_sql_injection_attempts_in_values_are_inert(repo) -> None:
    nasty = "x'; DROP TABLE response_actions; --"
    aid = repo.insert_action(act(0, reason=nasty, actor=nasty, error=nasty))
    repo.update_action(aid, ["pending"], "rejected", T0, error=nasty, actor=nasty)
    got = repo.get_action(aid)
    assert got.reason == nasty and got.error == nasty and repo.counts().actions == 1


def test_audit_roundtrip_filter_and_order(repo) -> None:
    for i in range(5):
        repo.add_audit(AuditEntry(T0 + i * NS, "proposed" if i % 2 == 0 else "approved", i % 2 + 1, "cli:me", {"i": i, "名前": "値", "n": {"a": [1, None]}}))
    got = repo.query_audit()
    assert [e.detail["i"] for e in got] == [4, 3, 2, 1, 0] and all(e.id > 0 for e in got)
    assert got[0].detail == {"i": 4, "名前": "値", "n": {"a": [1, None]}}
    assert [e.detail["i"] for e in repo.query_audit(action_id=1)] == [4, 2, 0]
    assert [e.detail["i"] for e in repo.query_audit(since_ns=T0 + 3 * NS)] == [4, 3] and len(repo.query_audit(limit=2)) == 2


def test_purge_response_deletes_old_audit_and_only_finished_actions(repo) -> None:
    keep = {s: repo.insert_action(act(0, status=s)) for s in ("pending", "approved", "applied", "removing")}
    gone = {s: repo.insert_action(act(0, status=s, addr=f"198.51.100.{n}")) for n, s in enumerate(TERMINAL_STATUSES)}
    new = repo.insert_action(act(0, status="removed", addr="198.51.100.99", updated_ns=T0 + 100 * NS))
    for i in range(3):
        repo.add_audit(AuditEntry(T0 + i * NS, "x"))
    repo.add_audit(AuditEntry(T0 + 100 * NS, "recent"))
    total = 0
    while (n := repo.purge_batch("response", T0 + 50 * NS, 2)) > 0:
        total += n
    assert total == 3 + len(TERMINAL_STATUSES)
    assert all(repo.get_action(i) is not None for i in (*keep.values(), new)) and all(repo.get_action(i) is None for i in gone.values())
    assert [e.event for e in repo.query_audit()] == ["recent"]


def test_purge_batch_limit_covers_audit_and_actions_together(repo) -> None:
    for i in range(3):
        repo.add_audit(AuditEntry(T0 + i, "x"))
        repo.insert_action(act(0, status="removed", addr=f"198.51.100.{i + 1}"))
    assert repo.purge_batch("response", T0 + 10 * NS, 4) == 4 and repo.purge_batch("response", T0 + 10 * NS, 4) == 2


def test_differential_memory_vs_sqlite_random_operations(tmp_path) -> None:
    """独立な 2 実装(メモリ / SQLite)に、同じ乱数の操作列を当てて、結果が一致すること(CAS・遷移の例外・検索・削除)。"""
    mem, sql = MemoryRepository(), SqlRepository(SqliteConnector(":memory:"))
    mem.migrate(), sql.migrate()
    rng = random.Random(2026)
    ids: list[int] = []
    for step in range(1500):
        op = rng.random()
        if op < 0.25:
            a = act(rng.randint(0, 60), rng.choice(ACTION_STATUSES), addr=f"203.0.113.{rng.randint(1, 20)}", direction=rng.choice(["in", "out"]))
            i1, i2 = mem.insert_action(a), sql.insert_action(a)
            ids.append((i1, i2))
        elif op < 0.6 and ids:
            i1, i2 = rng.choice(ids)
            old = rng.sample(ACTION_STATUSES, rng.randint(0, 3))
            new = rng.choice(ACTION_STATUSES)
            r = []
            for repo, i in ((mem, i1), (sql, i2)):
                try:
                    r.append(repo.update_action(i, old, new, T0 + step, actor="u"))
                except ValueError:
                    r.append("ValueError")
            assert r[0] == r[1], (old, new, r)
        elif op < 0.7:
            e = AuditEntry(T0 + rng.randint(0, 60) * NS, "e", rng.randint(0, 3), "a", {"k": step})
            mem.add_audit(e), sql.add_audit(e)
        elif op < 0.8:
            cut, lim = T0 + rng.randint(0, 80) * NS, rng.randint(1, 5)
            assert mem.purge_batch("response", cut, lim) == sql.purge_batch("response", cut, lim)
        else:
            kw = dict(statuses=rng.choice([None, ["pending"], ["applied", "failed"], list(ACTION_STATUSES)]), limit=rng.randint(1, 8),
                      since_ns=T0 + rng.randint(0, 60) * NS, addr=rng.choice([None, "203.0.113.5", "203.0.113.9"]))
            strip = lambda rows: [a.to_dict() | {"id": 0} for a in rows]  # noqa: E731 - id は実装ごとに違ってよい
            assert strip(mem.query_actions(**kw)) == strip(sql.query_actions(**kw))
            q = dict(since_ns=T0 + rng.randint(0, 60) * NS, limit=rng.randint(1, 8))
            assert [(e.ts_ns, e.event, e.action_id, e.detail) for e in mem.query_audit(**q)] == [(e.ts_ns, e.event, e.action_id, e.detail) for e in sql.query_audit(**q)]
    assert mem.counts().actions == sql.counts().actions


def test_sqlite_check_constraints_reject_bad_values_even_if_written_directly(tmp_path) -> None:
    import sqlite3

    r = make_repo("sqlite", tmp_path)
    r.migrate()
    c = sqlite3.connect(tmp_path / "t.db")
    base = "INSERT INTO response_actions (created_ns, updated_ns, status, direction, addr, ttl_s, source) VALUES (1, 1, ?, ?, 'a', ?, ?)"
    c.execute(base, ("pending", "in", 5, "alert"))
    for args in (("bogus", "in", 5, "alert"), ("pending", "up", 5, "alert"), ("pending", "in", 0, "alert"), ("pending", "in", 5, "x")):
        with pytest.raises(sqlite3.IntegrityError):
            c.execute(base, args)


def test_transition_table_is_closed() -> None:
    assert set(ALLOWED_TRANSITIONS) == set(ACTION_STATUSES)
    assert all(set(v) <= set(ACTION_STATUSES) for v in ALLOWED_TRANSITIONS.values())
    assert all(not ALLOWED_TRANSITIONS[s] for s in ("rejected", "expired", "removed", "dry_run"))
    # どの状態からも、終わった状態か applied に、有限回でたどり着ける(行き止まりの輪が無い)
    for s in ACTION_STATUSES:
        seen, todo = {s}, [s]
        while todo:
            for n in ALLOWED_TRANSITIONS[todo.pop()]:
                if n not in seen:
                    seen.add(n)
                    todo.append(n)
        assert seen & {"rejected", "expired", "removed", "dry_run"}


def test_action_record_validation() -> None:
    ok = dict(id=0, created_ns=1, updated_ns=1, status="pending", direction="in", addr="1.2.3.4", ttl_s=60)
    ActionRecord(**ok)
    for bad in ({"status": "x"}, {"direction": "up"}, {"addr": "1.2.3.0/24"}, {"addr": "::ffff:1.2.3.4"}, {"addr": "1.2.3.4 "}, {"ttl_s": 0}, {"ttl_s": 8 * 86400}, {"source": "x"}):
        with pytest.raises(ValueError):
            ActionRecord(**{**ok, **bad})
