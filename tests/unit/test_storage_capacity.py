"""R3: 保存の容量管理・出荷時の保存設定・DB ごとの差を出さないこと。

方針の確認点:
  * 削除の順番と上限の判定は、DB の種類に依存しない(memory / SQLite / PostgreSQL で同じ試験)。
  * 古いフローから消し、アラートと学習(「初めて」の記録)は残す。どうしても収まらないときだけ、最後に消す。
  * SQLite は、行を消してもファイルが縮まないことがある: 実際のファイルの大きさまで確かめる。
"""

from __future__ import annotations

import io
import sqlite3
import stat
import subprocess
from contextlib import closing
from pathlib import Path

import pytest
from storage_helpers import KINDS, NS, T0, make_repo, mkflow

from netsentinel.cli import service_cmd
from netsentinel.config.example import example_toml
from netsentinel.config.loader import parse_config
from netsentinel.core.errors import StorageError
from netsentinel.core.models import (
    Alert,
    AuditEntry,
    FlowQuery,
    HealthEvent,
    SeenRow,
    Severity,
    TlsRow,
)
from netsentinel.stats.health import HealthMonitor, HealthSample
from netsentinel.storage import (
    LATEST_VERSION,
    MIGRATIONS,
    CapacityPolicy,
    MemoryRepository,
    Purger,
    RetentionPolicy,
    SqliteConnector,
    SqlRepository,
    enforce_capacity,
)
from netsentinel.storage.writer import StorageWriter

MB = 1024 * 1024


def alert(i: int, message: str = "x" * 200) -> Alert:
    return Alert(T0 + i * NS, "fanout", "many_peers", Severity.MEDIUM, "10.0.0.5", "", message, {"observed": 300})


def fill(repo, *, flows: int = 0, alerts: int = 0, events: int = 0, seen: int = 0, first: int = 0) -> int:
    run = repo.start_run(T0)
    for i in range(0, flows, 2000):
        repo.insert_flows(run, [mkflow(first + k) for k in range(i, min(i + 2000, flows))])
    for i in range(0, alerts, 500):
        repo.insert_alerts(run, [alert(k) for k in range(i, min(i + 500, alerts))])
    for i in range(0, events, 500):
        repo.insert_events(run, [HealthEvent(T0 + k * NS, 1, "drops", "y" * 100) for k in range(i, min(i + 500, events))])
    for i in range(0, seen, 500):
        repo.upsert_seen([SeenRow("10.0.0.5", "peer", f"198.51.{k // 256}.{k % 256}", T0, T0 + k * NS) for k in range(i, min(i + 500, seen))])
    return run


@pytest.fixture(params=KINDS)
def repo(request, tmp_path):
    r = make_repo(request.param, tmp_path)
    r.migrate()
    yield r
    r.close()


# ---------------------------------------------------------------- 出荷時の設定
def test_shipped_defaults_store_to_sqlite_with_a_2gb_cap_and_short_retention_for_other_peoples_data() -> None:
    st = parse_config(example_toml()).storage
    assert st.backend == "sqlite"
    assert st.retention.max_size_mb == 2048 and st.retention.min_free_mb == 512
    assert (st.retention.history_days, st.retention.alerts_days) == (30.0, 90.0)
    assert RetentionPolicy().history_days == 30 and RetentionPolicy().alerts_days == 90


@pytest.mark.parametrize("bad", ["max_size_mb = -1", "max_size_mb = 10", "min_free_mb = -1"])
def test_unusable_capacity_settings_are_rejected(bad: str) -> None:
    with pytest.raises(Exception, match="max_size_mb|min_free_mb"):
        parse_config(f"[storage.retention]\n{bad}\n")


# ---------------------------------------------------------------- どの DB でも同じ方針
def test_nothing_is_deleted_under_the_limit(repo) -> None:
    fill(repo, flows=2000, alerts=50)
    before = repo.counts()
    result = enforce_capacity(repo, CapacityPolicy(max_bytes=10_000 * MB), batch=500)
    assert not result.deleted and not result.over_limit and repo.counts() == before


def test_zero_means_unlimited(repo) -> None:
    fill(repo, flows=2000)
    assert not enforce_capacity(repo, CapacityPolicy(max_bytes=0), batch=500).deleted and repo.counts().flows == 2000


def test_the_oldest_flows_go_first_and_alerts_and_learning_stay(repo) -> None:
    fill(repo, flows=20_000, alerts=100, seen=100)
    used = repo.usage().used_bytes
    result = enforce_capacity(repo, CapacityPolicy(max_bytes=used), batch=1000)  # いまの使用量が上限 = 90% を超えている
    after = repo.counts()
    assert not result.over_limit and repo.usage().used_bytes <= used * 8 // 10
    assert 0 < after.flows < 20_000 and result.deleted == {"flows": 20_000 - after.flows}
    assert after.alerts == 100 and after.seen == 100
    first_kept = T0 + (20_000 - after.flows) * NS  # 新しいほうが残る
    assert not repo.query_flows(FlowQuery(until_ns=first_kept, limit=1))
    assert repo.query_flows(FlowQuery(since_ns=first_kept, until_ns=first_kept + NS, limit=1))


def test_alerts_and_then_learning_are_removed_only_as_a_last_resort(repo) -> None:
    base = repo.usage().used_bytes
    fill(repo, flows=2000, alerts=6000, events=1000, seen=500)
    used = repo.usage().used_bytes
    result = enforce_capacity(repo, CapacityPolicy(max_bytes=base + (used - base) // 3), batch=500)
    after = repo.counts()
    assert after.flows == 0 and after.events == 0 and 0 < after.alerts < 6000 and after.seen == 500 and not result.over_limit
    newest = repo.query_alerts(limit=1)[0]
    assert newest.ts_ns == T0 + 5999 * NS  # アラートも、古いものから


def test_an_impossible_limit_is_reported_and_terminates(repo) -> None:
    fill(repo, flows=1000, alerts=100, seen=100)
    result = enforce_capacity(repo, CapacityPolicy(max_bytes=1), batch=500)
    after = repo.counts()
    assert after.flows == after.alerts == after.seen == 0
    assert result.over_limit == (repo.usage().used_bytes > 1)  # メモリ上の保存先は、空なら 0 バイト


def test_text_with_nul_is_stored_the_same_way_everywhere(repo) -> None:
    run = repo.start_run(1, "if\x000")
    repo.insert_alerts(run, [alert(1, "a\x00b")])
    repo.insert_events(run, [HealthEvent(2, 1, "co\x00de", "m\x00")])
    repo.upsert_seen([SeenRow("10.0.0.5", "name", "bad\x00.example", 1, 2)])
    repo.upsert_tls([TlsRow("10.0.0.5", "t13", "s\x00ni", "192.0.2.1:443", 1, 2, 1)])
    repo.add_audit(AuditEntry(1, "e\x00", 0, "ac\x00tor", {"k": "v\x00"}))
    assert repo.query_alerts(limit=5)[0].message == "a\\x00b"
    assert repo.query_events(limit=5)[0].code == "co\\x00de"
    assert repo.query_seen(5)[0].value == "bad\\x00.example"
    assert repo.query_tls(5, sni="s\x00ni")[0].sni == "s\\x00ni"  # 検索の値も同じ形にそろえる
    assert repo.query_audit()[0].actor == "ac\\x00tor" and repo.query_audit()[0].detail == {"k": "v\x00"}  # JSON の中は元のまま
    assert repo.runs()[0].iface == "if\\x000"


# ---------------------------------------------------------------- SQLite: 実際のディスク使用量
def sqlite_repo(tmp_path: Path, max_bytes: int = 0, name: str = "c.db") -> SqlRepository:
    r = SqlRepository(SqliteConnector(tmp_path / name, max_bytes=max_bytes))
    r.migrate()
    return r


def disk(tmp_path: Path, name: str = "c.db") -> int:
    return sum(p.stat().st_size for p in (tmp_path / name, tmp_path / f"{name}-wal") if p.exists())


def pragma(path: Path, name: str) -> int:
    with closing(sqlite3.connect(path)) as c:
        return int(c.execute(f"PRAGMA {name}").fetchone()[0])


def test_the_file_really_shrinks_after_trimming(tmp_path) -> None:
    r = sqlite_repo(tmp_path)
    fill(r, flows=40_000)
    big = disk(tmp_path)
    enforce_capacity(r, CapacityPolicy(max_bytes=r.usage().used_bytes // 2), batch=2000)
    assert pragma(tmp_path / "c.db", "auto_vacuum") == 2  # 新しい DB は、少しずつ返せる形で作る
    assert disk(tmp_path) < big * 0.55
    assert r.usage().allocated_bytes == disk(tmp_path) and r.usage().free_disk_bytes > 0
    r.close()


def test_the_file_never_grows_past_the_limit_and_writing_resumes_after_trimming(tmp_path) -> None:
    limit = 8 * MB
    r = sqlite_repo(tmp_path, max_bytes=limit)
    run = r.start_run(T0)
    error = None
    for i in range(0, 200_000, 2000):
        try:
            r.insert_flows(run, [mkflow(k) for k in range(i, i + 2000)])
        except StorageError as exc:
            error, stopped = exc, i
            break
    assert error is not None and error.retryable  # 上限: 待てば直る失敗(容量管理が空ければ、書けるようになる)
    assert (tmp_path / "c.db").stat().st_size <= limit
    result = enforce_capacity(r, CapacityPolicy(max_bytes=limit), batch=2000)  # 上限いっぱいでも、削除はできる
    assert result.deleted["flows"] > 0 and not result.over_limit
    r.insert_flows(run, [mkflow(k) for k in range(stopped, stopped + 2000)])
    assert disk(tmp_path) <= limit + 1 * MB  # WAL を含めても、ほぼ上限の中
    r.close()


def test_a_database_made_before_this_version_stays_bounded_and_can_be_compacted(tmp_path) -> None:
    path = tmp_path / "c.db"
    with closing(sqlite3.connect(path)) as c:  # 前の版が作った DB(auto_vacuum = NONE)を再現
        c.execute("PRAGMA journal_mode = WAL")
        c.execute("CREATE TABLE marker (x)")
    r = sqlite_repo(tmp_path)
    assert pragma(path, "auto_vacuum") == 0
    fill(r, flows=40_000, alerts=10)
    big = disk(tmp_path)
    cap = CapacityPolicy(max_bytes=r.usage().used_bytes // 2)
    result = enforce_capacity(r, cap, batch=2000)
    assert not result.over_limit and result.needs_compact  # 中身は減るが、ファイルは縮まないので知らせる
    again = enforce_capacity(r, cap, batch=2000)
    assert not again.deleted  # 縮まないことを理由に、消し続けない
    other = SqlRepository(SqliteConnector(path, busy_timeout_ms=100))
    other.counts()
    with pytest.raises(StorageError, match="止めてから"):
        r.compact()  # ほかに使っているもの(サービス)がいる間は、何もしない
    other.close()
    r.compact()
    assert pragma(path, "auto_vacuum") == 2 and disk(tmp_path) < big * 0.6 and r.counts().alerts == 10
    r.close()


def test_a_backup_is_a_consistent_private_copy_that_never_overwrites(tmp_path) -> None:
    r = sqlite_repo(tmp_path)
    fill(r, flows=3000, alerts=20, seen=30)
    dest = tmp_path / "backup.db"
    r.backup(dest)
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    copy = SqlRepository(SqliteConnector(dest))
    assert copy.counts() == r.counts()
    with pytest.raises(StorageError, match="すでに"):
        r.backup(dest)
    with pytest.raises(StorageError):
        MemoryRepository().backup(tmp_path / "m.db")
    copy.close()
    r.close()


# ---------------------------------------------------------------- 定期処理と警告
def test_the_purger_enforces_the_limit_and_reports_a_low_disk(tmp_path) -> None:
    r = sqlite_repo(tmp_path)
    fill(r, flows=20_000)
    cap = CapacityPolicy(max_bytes=r.usage().used_bytes, min_free_bytes=1 << 62)  # 空きは必ず足りない扱い
    p = Purger(r, RetentionPolicy(flows_days=0), capacity=cap, start=False)
    result = p.check_capacity()
    assert result is not None and result.deleted["flows"] > 0 and result.low_disk
    assert p.capacity_status is result
    p.close()
    r.close()


def test_health_names_a_low_disk_and_a_database_that_cannot_be_kept_small() -> None:
    def codes(**kw) -> set[str]:
        ev = HealthMonitor()
        return {i.code for i in ev.evaluate(HealthSample(storage_enabled=True, **kw), 10 * NS).issues}

    assert "storage_low_disk" in codes(storage_low_disk_mb=12)
    assert "storage_low_disk" in codes(storage_low_disk_mb=0)
    assert "storage_over_limit" in codes(storage_over_limit=True)
    assert not {"storage_low_disk", "storage_over_limit"} & codes()


# ---------------------------------------------------------------- 上限・ディスク満杯でも、取り込みは続く
def test_ingest_goes_on_when_the_limit_is_reached(tmp_path) -> None:
    limit = 8 * MB
    r = sqlite_repo(tmp_path, max_bytes=limit)
    run = r.start_run(T0)
    w = StorageWriter(r, run, flush_interval_s=0.02, batch_size=500, queue_max=2000, overflow="block", backoff_initial_s=0.02, backoff_max_s=0.1)
    p = Purger(r, RetentionPolicy(0, 0, 0, 0, 0, 0), capacity=CapacityPolicy(max_bytes=limit), batch=2000, pause_s=0, first_delay_s=0.02,
               capacity_interval_s=0.02)
    total = 80_000  # 上限の数倍
    for i in range(total):
        w.on_flow(mkflow(i))
    w.close(60)
    p.close()
    assert w.stats().lost == 0 and w.stats().written_flows == total
    assert 0 < r.counts().flows < total and r.query_flows(FlowQuery(limit=1))[0].flow_id == total  # 新しいものが残る
    assert disk(tmp_path) <= limit + 1 * MB
    r.close()


@pytest.fixture
def tiny_disk(tmp_path):
    """4 MiB の本物のディスク(tmpfs)。マウントする権限が無ければ、この試験は飛ばす。"""
    mnt = tmp_path / "full"
    mnt.mkdir()
    try:
        ok = subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m", "tmpfs", str(mnt)], capture_output=True, check=False).returncode == 0
    except OSError:
        ok = False
    if not ok:
        pytest.skip("tmpfs をマウントできません(root が必要)")
    yield mnt
    subprocess.run(["umount", "-l", str(mnt)], check=True)


def test_a_really_full_disk_is_a_retryable_error_and_writing_resumes_when_space_returns(tiny_disk) -> None:
    r = SqlRepository(SqliteConnector(tiny_disk / "c.db"))
    r.migrate()
    run = r.start_run(T0)
    ballast = tiny_disk / "other-files"
    ballast.write_bytes(b"x" * (2 * MB))  # ほかのファイルがディスクを使っている
    written = 0
    with pytest.raises(StorageError) as err:
        for i in range(0, 200_000, 1000):
            r.insert_flows(run, [mkflow(k) for k in range(i, i + 1000)])
            written = i + 1000
    assert err.value.retryable and written > 0
    assert r.counts().flows == written  # 失敗した分は、途中まで残らない
    assert r.usage().free_disk_bytes < 1 * MB
    ballast.unlink()
    r.insert_flows(run, [mkflow(k) for k in range(written, written + 1000)])
    assert r.counts().flows == written + 1000
    r.close()


# ---------------------------------------------------------------- コマンド
def db_cli(tmp_path: Path, *args: str) -> tuple[int, str]:
    cfg = tmp_path / "c.toml"
    cfg.write_text(f'[storage]\nbackend = "sqlite"\npath = "{tmp_path / "c.db"}"\n', encoding="utf-8")
    out = io.StringIO()
    code = service_cmd.db_main([args[0], "-c", str(cfg), *args[1:]], env={}, out=out)
    return code, out.getvalue()


def test_db_commands_show_usage_back_up_and_compact(tmp_path, capsys) -> None:
    r = sqlite_repo(tmp_path)
    fill(r, flows=2000, alerts=5)
    r.close()
    code, out = db_cli(tmp_path, "status")
    assert code == 0 and "上限: 2.0 GiB" in out and "ディスクの空き" in out
    dest = tmp_path / "b.db"
    code, out = db_cli(tmp_path, "backup", str(dest))
    assert code == 0 and dest.exists() and stat.S_IMODE(dest.stat().st_mode) == 0o600
    code, out = db_cli(tmp_path, "backup", str(dest))
    assert code == 1 and "すでに" in capsys.readouterr().err
    code, out = db_cli(tmp_path, "compact")
    assert code == 0 and "作り直しました" in out
    copy = SqlRepository(SqliteConnector(dest))  # 写しから復元できる(そのまま開ける)
    assert copy.counts().flows == 2000 and copy.counts().alerts == 5
    copy.close()


# ---------------------------------------------------------------- 古い版の DB からの更新
@pytest.mark.parametrize("old", range(1, LATEST_VERSION))
@pytest.mark.parametrize("kind", ["sqlite", "postgres"])
def test_a_database_of_any_older_version_upgrades_and_can_be_trimmed(kind: str, old: int, tmp_path, monkeypatch) -> None:
    r = make_repo(kind, tmp_path)
    with monkeypatch.context() as m:  # 版 old の時点のプログラムが作った DB を再現する
        m.setattr("netsentinel.storage.sql.MIGRATIONS", MIGRATIONS[:old])
        m.setattr("netsentinel.storage.sql.LATEST_VERSION", old)
        assert r.migrate() == list(range(1, old + 1))
        fill(r, flows=5000)  # 空の表の分より、データが十分に大きい量
        if old >= 2:
            with r._lock:  # 版が古いので、当時の列だけで書く
                r._connection().execute("INSERT INTO alerts (run_id, ts_ns, detector, kind, severity, src, dst, message, details) "
                                        "SELECT id, 5, 'fanout', 'many_peers', 2, '10.0.0.5', '', 'old', '{}' FROM runs")
    assert r.migrate() == list(range(old + 1, LATEST_VERSION + 1))
    counts = r.counts()
    assert counts.schema_version == LATEST_VERSION and counts.flows == 5000 and counts.alerts == (1 if old >= 2 else 0)
    result = enforce_capacity(r, CapacityPolicy(max_bytes=r.usage().used_bytes), batch=200)
    assert result.deleted.get("flows", 0) > 0 and r.counts().alerts == counts.alerts
    r.close()


def test_config_check_warns_when_the_disk_is_smaller_than_the_limit(tmp_path) -> None:
    cfg = tmp_path / "c.toml"
    for mb, warned in ((64, False), (10**9, True)):
        cfg.write_text(f'[agent]\niface = "eth0"\n[storage]\nbackend = "sqlite"\npath = "{tmp_path / "x.db"}"\n[storage.retention]\nmax_size_mb = {mb}\n',
                       encoding="utf-8")
        out = io.StringIO()
        assert service_cmd.config_main(["check", "-c", str(cfg)], env={}, out=out) == 0
        assert ("足りません" in out.getvalue()) is warned


def test_an_old_database_already_over_the_limit_can_still_be_upgraded(tmp_path, monkeypatch) -> None:
    """上限より大きい古い版の DB: 上限の歯止めで表を作れないと、削除もできないまま止まってしまう。"""
    r = sqlite_repo(tmp_path, name="seed.db")
    r.close()
    path = tmp_path / "c.db"
    old = SqlRepository(SqliteConnector(path))
    with monkeypatch.context() as m:
        m.setattr("netsentinel.storage.sql.MIGRATIONS", MIGRATIONS[:3])
        m.setattr("netsentinel.storage.sql.LATEST_VERSION", 3)
        old.migrate()
        fill(old, flows=20_000)
    old.close()
    limit = disk(tmp_path) // 2
    r = sqlite_repo(tmp_path, max_bytes=limit)  # migrate まで通る
    assert r.schema_version() == LATEST_VERSION
    enforce_capacity(r, CapacityPolicy(max_bytes=limit), batch=2000)
    assert r.usage().used_bytes <= limit and r.counts().flows > 0
    r.close()
