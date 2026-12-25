"""SQL 実装だけの性質: マイグレーションの安全策、ファイルの権限、ロック、原子性、メモリ実装との差分テスト。"""

from __future__ import annotations

import os
import random
import sqlite3
import stat

import pytest
from storage_helpers import NS, T0, make_repo, mkflow

from netsentinel.core.errors import StorageError
from netsentinel.core.models import Counters, FlowQuery, HealthEvent, TrafficRow
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector
from netsentinel.storage.schema import MIGRATIONS, POSTGRES, SQLITE, Migration


def raw(path) -> sqlite3.Connection:
    return sqlite3.connect(path, isolation_level=None)


# ---------------------------------------------------------------- マイグレーション
def test_migration_records_checksum_and_name(tmp_path) -> None:
    r = make_repo("sqlite", tmp_path)
    r.migrate()
    row = raw(tmp_path / "t.db").execute("SELECT version, name, checksum FROM schema_migrations").fetchall()
    assert row == [(1, "initial", MIGRATIONS[0].checksum(SQLITE)), (2, "alerts", MIGRATIONS[1].checksum(SQLITE)),
                   (3, "response", MIGRATIONS[2].checksum(SQLITE)), (4, "alert_evidence", MIGRATIONS[3].checksum(SQLITE)),
                   (5, "history", MIGRATIONS[4].checksum(SQLITE)), (6, "tls_clients", MIGRATIONS[5].checksum(SQLITE)),
                   (7, "suppressions", MIGRATIONS[6].checksum(SQLITE))]
    assert len(row[0][2]) == 64


def test_tampered_checksum_is_refused(tmp_path) -> None:
    r = make_repo("sqlite", tmp_path)
    r.migrate()
    raw(tmp_path / "t.db").execute("UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 1")
    with pytest.raises(StorageError, match="チェックサム"):
        SqlRepository(SqliteConnector(tmp_path / "t.db")).migrate()


def test_newer_schema_is_refused_and_left_untouched(tmp_path) -> None:
    r = make_repo("sqlite", tmp_path)
    r.migrate()
    c = raw(tmp_path / "t.db")
    c.execute("INSERT INTO schema_migrations VALUES (8, 'from_the_future', 'x', 0)")
    before = c.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
    with pytest.raises(StorageError, match="新しい"):
        SqlRepository(SqliteConnector(tmp_path / "t.db")).migrate()
    assert c.execute("SELECT COUNT(*) FROM sqlite_master").fetchone() == before
    assert c.execute("SELECT COUNT(*) FROM schema_migrations").fetchone() == (8,)


def test_missing_middle_migration_is_refused(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("netsentinel.storage.sql.LATEST_VERSION", 9)
    fake = Migration(8, "eighth", lambda d: ["CREATE TABLE extra (x INTEGER)"])
    fake3 = Migration(9, "ninth", lambda d: ["CREATE TABLE extra3 (x INTEGER)"])
    monkeypatch.setattr("netsentinel.storage.sql.MIGRATIONS", (*MIGRATIONS, fake, fake3))
    r = SqlRepository(SqliteConnector(tmp_path / "g.db"))
    assert r.migrate() == [1, 2, 3, 4, 5, 6, 7, 8, 9]
    c = raw(tmp_path / "g.db")
    c.execute("DELETE FROM schema_migrations WHERE version = 8")
    with pytest.raises(StorageError, match="欠け"):
        SqlRepository(SqliteConnector(tmp_path / "g.db")).migrate()


def test_upgrade_applies_only_new_migrations_atomically(tmp_path, monkeypatch) -> None:
    r = make_repo("sqlite", tmp_path)
    r.migrate()
    r.insert_events(r.start_run(1), [HealthEvent(1, 1, "c", "m")])
    good = Migration(8, "add_col", lambda d: ["ALTER TABLE health_events ADD COLUMN extra TEXT"])
    monkeypatch.setattr("netsentinel.storage.sql.LATEST_VERSION", 8)
    monkeypatch.setattr("netsentinel.storage.sql.MIGRATIONS", (*MIGRATIONS, good))
    r2 = SqlRepository(SqliteConnector(tmp_path / "t.db"))
    assert r2.migrate() == [8] and r2.schema_version() == 8 and r2.counts().events == 1  # データは残る
    # 途中で失敗する migration: 1 文目の変更も残らない
    bad = Migration(9, "bad", lambda d: ["CREATE TABLE half_done (x INTEGER)", "THIS IS NOT SQL"])
    monkeypatch.setattr("netsentinel.storage.sql.LATEST_VERSION", 9)
    monkeypatch.setattr("netsentinel.storage.sql.MIGRATIONS", (*MIGRATIONS, good, bad))
    with pytest.raises(StorageError):
        SqlRepository(SqliteConnector(tmp_path / "t.db")).migrate()
    c = raw(tmp_path / "t.db")
    assert c.execute("SELECT name FROM sqlite_master WHERE name = 'half_done'").fetchone() is None
    assert c.execute("SELECT MAX(version) FROM schema_migrations").fetchone() == (8,)


def test_migration_checksums_are_stable_and_dialect_specific() -> None:
    m = MIGRATIONS[0]
    assert m.checksum(SQLITE) == m.checksum(SQLITE) and m.checksum(SQLITE) != m.checksum(POSTGRES)
    # 適用済みの SQL を変えたら検出できる: 既知の version 1 の SQLite 版のチェックサムを固定しておく(変更したら、新しい version を足すこと)
    assert m.checksum(SQLITE) == "15bdd3c0595064309b55e3723cbd68a2579fc0e6dabbae5c12798a019c2e73a9"


def test_postgres_dialect_placeholder_conversion() -> None:
    assert POSTGRES.convert("SELECT ? , ?") == "SELECT %s , %s" and SQLITE.convert("SELECT ?") == "SELECT ?"
    with pytest.raises(ValueError):
        POSTGRES.convert("SELECT '100%' WHERE a = ?")
    for m in MIGRATIONS:  # 全 migration が両 dialect で作れて、PostgreSQL 版に ? や % が混ざらない
        for stmt in m.statements(POSTGRES):
            POSTGRES.convert(stmt)
            assert "AUTOINCREMENT" not in stmt and "BLOB" not in stmt


def test_all_sql_statements_convert_for_postgres() -> None:
    """リポジトリが使う SQL の定数が、PostgreSQL 向けの変換で壊れない(実 DB が無くても見つかる誤り)。"""
    from netsentinel.storage import sql

    for text in (sql._FLOW_INSERT, sql._TRAFFIC_UPSERT):  # noqa: SLF001
        converted = POSTGRES.convert(text)
        assert "?" not in converted and converted.count("%s") == text.count("?")


# ---------------------------------------------------------------- ファイル
def test_db_file_is_private_and_wal(tmp_path) -> None:
    r = make_repo("sqlite", tmp_path)
    r.migrate()
    mode = stat.S_IMODE(os.stat(tmp_path / "t.db").st_mode)
    assert mode & 0o077 == 0
    assert raw(tmp_path / "t.db").execute("PRAGMA journal_mode").fetchone() == ("wal",)


def test_existing_db_permissions_are_not_changed(tmp_path) -> None:
    p = tmp_path / "e.db"
    p.touch()
    os.chmod(p, 0o640)
    SqlRepository(SqliteConnector(p)).migrate()
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o640  # 利用者が決めた権限は変えない


def test_missing_parent_directory_is_a_clear_error(tmp_path) -> None:
    with pytest.raises(StorageError, match="置き場所"):
        SqlRepository(SqliteConnector(tmp_path / "nodir" / "x.db")).migrate()


def test_symlinked_db_path_is_refused(tmp_path) -> None:
    target = tmp_path / "real.db"
    target.touch()
    link = tmp_path / "link.db"
    link.symlink_to(target)
    with pytest.raises(StorageError):
        SqlRepository(SqliteConnector(link)).migrate()


def test_data_survives_reopen(tmp_path) -> None:
    r = make_repo("sqlite", tmp_path)
    r.migrate()
    rid = r.start_run(1)
    r.insert_flows(rid, [mkflow(0)])
    r.close()
    r2 = SqlRepository(SqliteConnector(tmp_path / "t.db"))
    assert r2.migrate() == [] and r2.query_flows(FlowQuery())[0] == mkflow(0)


def test_foreign_keys_are_enforced(tmp_path) -> None:
    r = make_repo("sqlite", tmp_path)
    r.migrate()
    rid = r.start_run(1)
    r.insert_flows(rid, [mkflow(0)])
    with pytest.raises(sqlite3.IntegrityError):
        with r._lock:  # noqa: SLF001  run を直接消そうとしても、参照があれば拒否される
            r._connection().execute("DELETE FROM runs WHERE id = ?", (rid,))  # noqa: SLF001


# ---------------------------------------------------------------- 失敗の性質
def test_failed_batch_is_rolled_back_entirely_and_not_retryable(tmp_path) -> None:
    r = make_repo("sqlite", tmp_path)
    r.migrate()
    rid = r.start_run(1)
    from dataclasses import replace

    bad = replace(mkflow(1), client_addr=None)  # NOT NULL 違反
    with pytest.raises(StorageError) as e:
        r.insert_flows(rid, [mkflow(0), bad, mkflow(2)])
    assert e.value.retryable is False
    assert r.counts().flows == 0  # 1 件目も入っていない(全部入るか、何も入らない)
    assert r.insert_flows(rid, [mkflow(0)]) == 1  # 失敗のあとも、使い続けられる


def test_missing_schema_is_not_retryable(tmp_path) -> None:
    r = make_repo("sqlite", tmp_path)  # migrate していない
    with pytest.raises(StorageError) as e:
        r.start_run(1)
    assert e.value.retryable is False and "no such table" in str(e.value)


def test_locked_database_is_retryable(tmp_path) -> None:
    path = tmp_path / "l.db"
    a = SqlRepository(SqliteConnector(path))
    a.migrate()
    b = SqlRepository(SqliteConnector(path, busy_timeout_ms=50))
    holder = raw(path)
    holder.execute("BEGIN IMMEDIATE")  # 別のプロセスが書き込み中
    try:
        with pytest.raises(StorageError) as e:
            b.start_run(1)
        assert e.value.retryable is True
    finally:
        holder.execute("ROLLBACK")
    assert b.start_run(2) > 0  # ロックが外れたら、そのまま使える


def test_error_messages_never_contain_the_dsn_password() -> None:
    from netsentinel.storage import PostgresConnector

    class Boom(Exception):
        pass

    c = PostgresConnector("postgresql://u:s3cretpw@127.0.0.1:1/db?connect_timeout=1")
    assert "s3cret" not in c.describe()
    try:
        c.connect()
    except StorageError as exc:
        assert "s3cret" not in str(exc)
        assert "psycopg" in str(exc) or "接続" in str(exc)  # psycopg が無ければ導入の案内、あれば接続失敗


def test_repository_serializes_concurrent_threads(tmp_path) -> None:
    import threading

    r = make_repo("sqlite", tmp_path)
    r.migrate()
    rid = r.start_run(1)
    errors: list[Exception] = []

    def worker(k: int) -> None:
        try:
            for i in range(50):
                r.insert_flows(rid, [mkflow(k * 1000 + i)])
                r.query_flows(FlowQuery(limit=5))
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    ts = [threading.Thread(target=worker, args=(k,)) for k in range(4)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    assert not errors and r.counts().flows == 200


# ---------------------------------------------------------------- メモリ実装との差分(独立した 2 実装の検算)
@pytest.mark.parametrize("seed", range(12))
def test_random_operations_agree_between_memory_and_sql(seed: int, tmp_path) -> None:
    rng = random.Random(seed)
    mem = MemoryRepository()
    sql = SqlRepository(SqliteConnector(":memory:"))
    for r in (mem, sql):
        r.migrate()
    runs = [mem.start_run(1), mem.start_run(2)]
    assert [sql.start_run(1), sql.start_run(2)] == runs  # 連番が同じになるのは、実装の都合(契約ではない)
    fid = 0
    for _ in range(120):
        op = rng.choice(["flows", "flows", "traffic", "event", "purge", "query", "dup"])
        if op in ("flows", "dup"):
            n = rng.randint(1, 6)
            batch = []
            for _i in range(n):
                fid = fid + 1 if op == "flows" else rng.randint(1, max(fid, 1))
                batch.append(mkflow(fid % 400, run_end=T0 + rng.randint(0, 50) * NS, flow_id=fid, segment=rng.randint(0, 1),
                                    v6=rng.random() < 0.3, proto=rng.choice([6, 17, 1]), server_port=rng.choice([53, 80, 443])))
            run = rng.choice(runs)
            assert mem.insert_flows(run, batch) == sql.insert_flows(run, batch)
        elif op == "traffic":
            rows = [TrafficRow(60 * rng.randint(0, 20), Counters(packets_in=rng.randint(0, 9), bytes_out=rng.randint(0, 9999))) for _ in range(rng.randint(1, 4))]
            assert mem.add_traffic(rows) == sql.add_traffic(rows)
        elif op == "event":
            evs = [HealthEvent(rng.randint(0, 100), rng.randint(0, 2), rng.choice(["a", "b"]), "m") for _ in range(rng.randint(1, 3))]
            run = rng.choice(runs)
            assert mem.insert_events(run, evs) == sql.insert_events(run, evs)
        elif op == "purge":
            kind = rng.choice(["flows", "traffic", "events"])
            cut = {"flows": T0 + rng.randint(0, 50) * NS, "traffic": rng.randint(0, 21 * 60) * NS + rng.randint(0, 2), "events": rng.randint(0, 100)}[kind]
            lim = rng.randint(1, 5)
            assert mem.purge_batch(kind, cut, lim) == sql.purge_batch(kind, cut, lim)
        else:
            q = FlowQuery(since_ns=rng.choice([None, T0 + rng.randint(0, 50) * NS]), until_ns=rng.choice([None, T0 + rng.randint(0, 50) * NS]),
                          addr=rng.choice([None, "93.184.216.34", "2001:db8::5", "10.0.0.7"]), port=rng.choice([None, 53, 443]),
                          proto=rng.choice([None, 6, 17]), run_id=rng.choice([None, *runs]), limit=rng.randint(1, 30))
            assert mem.query_flows(q) == sql.query_flows(q)
        assert mem.counts() == sql.counts()
    assert mem.query_traffic(0, 10**6) == sql.query_traffic(0, 10**6)
    assert mem.query_events(0, 1000) == sql.query_events(0, 1000)


# ---------------------------------------------------------------- PostgreSQL の接続断からの復帰(実 DB なしで、ドライバを模して確かめる)
class OperationalError(Exception):  # psycopg の例外と同じ名前(分類は名前の継承で行う)
    pass


class DataError(Exception):
    pass


class FakePgConnection:
    """DB-API の最小の偽物。決まった呼び出しで失敗する。実行した SQL を記録する。"""

    def __init__(self, owner) -> None:
        self.owner, self.closed = owner, False

    def cursor(self):
        return FakePgCursor(self)

    def close(self) -> None:
        self.closed = True


class FakePgCursor:
    def __init__(self, conn) -> None:
        self.conn, self.rowcount = conn, 1

    def execute(self, sql, params=()):
        o = self.conn.owner
        o.executed.append(sql)
        if o.fail_next and sql.startswith("SELECT") and "FROM runs" in sql:
            exc, o.fail_next = o.fail_next, None
            raise exc
        if sql == "ROLLBACK" and o.rollback_fails:
            raise OperationalError("connection already closed")

    def fetchall(self):
        return []

    def fetchone(self):
        return (1,)

    def executemany(self, sql, rows):
        self.conn.owner.executed.append(sql)

    def close(self) -> None:
        pass


class FakePgConnector:
    dialect = POSTGRES

    def __init__(self) -> None:
        self.connects, self.executed, self.fail_next, self.rollback_fails = 0, [], None, False
        self.connections: list[FakePgConnection] = []

    def describe(self) -> str:
        return "postgres"

    def connect(self):
        self.connects += 1
        c = FakePgConnection(self)
        self.connections.append(c)
        return c


def test_postgres_connection_loss_is_retryable_and_reconnects_next_time() -> None:
    conn = FakePgConnector()
    repo = SqlRepository(conn)
    assert repo.runs() == [] and conn.connects == 1
    conn.fail_next = OperationalError("server closed the connection unexpectedly")
    with pytest.raises(StorageError) as e:
        repo.runs()
    assert e.value.retryable is True
    assert conn.connections[0].closed  # 壊れた接続は捨てた
    assert repo.runs() == [] and conn.connects == 2  # 次の呼び出しで、張り直した


def test_postgres_data_error_is_not_retryable_and_keeps_the_connection() -> None:
    conn = FakePgConnector()
    repo = SqlRepository(conn)
    repo.runs()
    conn.fail_next = DataError("invalid input")
    with pytest.raises(StorageError) as e:
        repo.runs()
    assert e.value.retryable is False and not conn.connections[0].closed
    repo.runs()
    assert conn.connects == 1  # 入力の誤りで、接続を捨てない


def test_postgres_broken_rollback_drops_the_connection() -> None:
    conn = FakePgConnector()
    repo = SqlRepository(conn)
    repo.runs()
    conn.fail_next, conn.rollback_fails = DataError("x"), True  # ROLLBACK もできない = 接続が壊れている
    with pytest.raises(StorageError):
        repo.runs()
    assert conn.connections[0].closed
    conn.rollback_fails = False
    repo.runs()
    assert conn.connects == 2


def test_postgres_uses_percent_s_placeholders_and_advisory_lock_for_migrate() -> None:
    conn = FakePgConnector()
    repo = SqlRepository(conn)
    repo.migrate()
    assert any("pg_advisory_xact_lock" in s for s in conn.executed)  # 複数の core が同時に migrate しても、1 つずつ
    assert all("?" not in s for s in conn.executed)  # SQLite 形式のプレースホルダが残っていない
    assert conn.executed[0] == "BEGIN" and conn.executed[-1] == "COMMIT"
