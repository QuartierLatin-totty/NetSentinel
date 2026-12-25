"""`netsentinel suppress`(Step 22): 規則の作成・一覧・終了、検査、DB の古さ、反映スレッド(SuppressionSync)、検知エンジンまでの往復。実 SQLite。"""

from __future__ import annotations

import io
import threading
import time

import pytest
from storage_helpers import NS, T0

from netsentinel.cli import suppress as cli
from netsentinel.cli.netsentinel import main as top
from netsentinel.core.errors import StorageError
from netsentinel.core.models import Alert, Severity, Suppression
from netsentinel.detect import DetectConfig, DetectionEngine
from netsentinel.service.suppress_sync import SuppressionSync
from netsentinel.storage import MemoryRepository, SqlRepository, SqliteConnector

TOML = '[storage]\nbackend = "sqlite"\npath = "{db}"\n'


class Env:
    def __init__(self, tmp_path) -> None:
        self.db = tmp_path / "n.db"
        self.cfg = tmp_path / "n.toml"
        self.cfg.write_text(TOML.format(db=self.db))
        self.cfg.chmod(0o600)
        self.now = T0
        repo = SqlRepository(SqliteConnector(self.db))
        repo.migrate()
        self.repo = repo

    def cli(self, *argv: str, who: str = "cli:tester") -> tuple[int, str]:
        out = io.StringIO()
        code = cli.main([argv[0], "-c", str(self.cfg), *argv[1:]], env={}, out=out, clock_ns=lambda: self.now, actor=lambda: who)
        return code, out.getvalue()


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.repo.close()


def test_add_list_end_roundtrip(env) -> None:
    code, out = env.cli("add", "--detector", "beacon", "--src", "10.0.0.5", "--dst", "93.184.216.34", "--for", "7d", "--reason", "社内の NTP 監視")
    assert code == 0 and "規則 1 を作りました" in out and "0 件に当てはまります" in out
    [r] = env.repo.query_suppressions(env.now)
    assert (r.detector, r.src, r.dst, r.actor, r.reason) == ("beacon", "10.0.0.5", "93.184.216.34", "cli:tester", "社内の NTP 監視")
    assert r.expires_ns - r.created_ns == 7 * 86_400 * NS
    code, out = env.cli("list")
    assert code == 0 and "detector=beacon src=10.0.0.5 dst=93.184.216.34" in out and "cli:tester" in out and "あと 168 時間" in out
    env.now += 10 * NS
    assert env.cli("end", "1")[0] == 0
    assert env.cli("list")[1].strip() == "(規則はありません)"
    assert "終了" in env.cli("list", "--all")[1]
    code, out = env.cli("end", "1")
    assert code == 1  # すでに終わっている


def test_add_previews_how_many_stored_alerts_match(env) -> None:
    run = env.repo.start_run(T0, "eth0", {})
    env.repo.insert_alerts(run, [Alert(T0 - i * 3600 * NS, "beacon", "tcp", Severity.MEDIUM, "10.0.0.5", "93.184.216.34", "m") for i in range(1, 4)]
                           + [Alert(T0 - NS, "beacon", "tcp", Severity.MEDIUM, "10.0.0.9", "93.184.216.34", "other")])
    code, out = env.cli("add", "--detector", "beacon", "--src", "10.0.0.5", "--reason", "x")
    assert code == 0 and "3 件に当てはまります" in out
    assert len(env.repo.query_alerts(0, 10)) == 4  # 保存したアラートは消さない


@pytest.mark.parametrize("argv, needle", [
    (["add", "--detector", "beacon", "--reason", "x"], "絞って"),  # 検知器だけでは作れない
    (["add", "--detector", "beacon", "--src", "10.0.0.0.5", "--reason", "x"], "IP アドレス"),
    (["add", "--detector", "beacon", "--src", "10.0.0.5", "--reason", "  "], "reason"),
])
def test_invalid_rules_are_refused(env, argv, needle, capsys) -> None:
    code, _ = env.cli(*argv)
    assert code != 0 and needle in capsys.readouterr().err
    assert env.repo.query_suppressions(env.now, active_only=False) == []


@pytest.mark.parametrize("ttl", ["30m", "400d", "abc", "0d", "-1d", "7"])
def test_bad_ttl_is_refused(env, ttl) -> None:
    with pytest.raises(SystemExit):
        env.cli("add", "--detector", "beacon", "--src", "10.0.0.5", "--for", ttl, "--reason", "x")


def test_unknown_detector_is_refused(env) -> None:
    with pytest.raises(SystemExit):
        env.cli("add", "--detector", "nope", "--src", "10.0.0.5", "--reason", "x")


def test_memory_backend_and_old_schema_are_refused(tmp_path, capsys) -> None:
    cfg = tmp_path / "m.toml"
    cfg.write_text('[storage]\nbackend = "memory"\n')
    cfg.chmod(0o600)
    assert cli.main(["list", "-c", str(cfg)], env={}, out=io.StringIO()) != 0
    assert "sqlite か postgres" in capsys.readouterr().err


def _v6_db(path) -> None:
    import sqlite3

    from netsentinel.storage.schema import MIGRATIONS, SQLITE

    c = sqlite3.connect(path, isolation_level=None)
    c.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_ns BIGINT NOT NULL)")
    for m in MIGRATIONS[:6]:
        for st in m.statements(SQLITE):
            c.execute(st)
        c.execute("INSERT INTO schema_migrations VALUES (?, ?, ?, 0)", (m.version, m.name, m.checksum(SQLITE)))
    c.close()


def test_old_schema_is_refused_until_migrated_then_upgrade_keeps_data(tmp_path, capsys) -> None:
    db = tmp_path / "v6.db"
    _v6_db(db)
    cfg = tmp_path / "o.toml"
    cfg.write_text(TOML.format(db=db))
    cfg.chmod(0o600)
    assert cli.main(["list", "-c", str(cfg)], env={}, out=io.StringIO()) != 0
    assert "db migrate" in capsys.readouterr().err
    repo = SqlRepository(SqliteConnector(db))
    assert repo.schema_version() == 6 and repo.migrate() == [7]
    run = repo.start_run(T0, "eth0", {})
    repo.insert_alerts(run, [Alert(T0, "beacon", "tcp", Severity.LOW, "10.0.0.5", "1.1.1.1", "m")])
    assert repo.add_suppression(Suppression(0, T0, T0 + NS, "beacon", src="10.0.0.5")) == 1 and len(repo.query_alerts()) == 1
    repo.close()
    assert cli.main(["list", "-c", str(cfg)], env={}, out=io.StringIO()) == 0


def test_hostile_text_is_neutralised_in_list(env) -> None:
    env.repo.add_suppression(Suppression(0, env.now, env.now + 3600 * NS, "dns_domain", subject="\x1b[2J<script>", reason="\x1b]0;evil\x07x", actor="cli:a\x1bb"))
    out = env.cli("list")[1]
    assert "\x1b" not in out and "\x07" not in out


def test_top_level_dispatch(env) -> None:
    assert top(["suppress", "list", "-c", str(env.cfg)]) == 0


# ---------------------------------------------------------------- 反映スレッド → エンジン
class _Flaky(MemoryRepository):
    fail = False

    def query_suppressions(self, now_ns, *, active_only=True, limit=1000):
        if self.fail:
            raise StorageError("down", retryable=True)
        return super().query_suppressions(now_ns, active_only=active_only, limit=limit)


def test_sync_applies_loads_replaces_and_survives_db_errors() -> None:
    repo = _Flaky()
    repo.migrate()
    clock = [T0]
    got: list[tuple[Suppression, ...]] = []
    sync = SuppressionSync(repo, lambda rules: got.append(tuple(rules)), clock_ns=lambda: clock[0], start=False)
    assert got == [] and sync.rules == ()  # 規則が無いうちは、差し替えない(変化が無い)
    rid = repo.add_suppression(Suppression(0, T0, T0 + 100 * NS, "beacon", src="10.0.0.5"))
    assert sync.sync_once() and len(got) == 1 and got[0][0].id == rid
    assert sync.sync_once() and len(got) == 1  # 変わらなければ、また差し替えない
    repo.fail = True
    assert sync.sync_once() is False and sync.failures == 1 and sync.last_error == "down"
    assert len(got) == 1 and sync.rules[0].id == rid  # 読めないあいだは、直前の規則のまま
    repo.fail = False
    clock[0] = T0 + 200 * NS  # 期限が来た
    assert sync.sync_once() and got[-1] == () and sync.last_error == ""
    repo.close()


def test_cli_written_rule_reaches_a_running_engine_and_ending_it_restores_alerts(env) -> None:
    sink: list[Alert] = []
    eng = DetectionEngine(DetectConfig(), on_alert=[sink.append], detectors=[])
    sync = SuppressionSync(env.repo, eng.set_suppressions, interval_s=0.05, clock_ns=lambda: env.now, start=True)
    try:
        a = Alert(T0 + NS, "beacon", "tcp", Severity.MEDIUM, "10.0.0.5", "93.184.216.34", "m")
        eng._emit(a)  # noqa: SLF001
        assert len(sink) == 1
        assert env.cli("add", "--detector", "beacon", "--src", "10.0.0.5", "--reason", "誤検知")[0] == 0
        _wait(lambda: eng.stats().suppression_rules == 1)
        eng._emit(Alert(T0 + 1000 * NS, "beacon", "tcp", Severity.MEDIUM, "10.0.0.5", "93.184.216.35", "m"))  # noqa: SLF001
        assert len(sink) == 1 and eng.stats().suppressed_fp == 1
        env.now += 10 * NS
        assert env.cli("end", "1")[0] == 0
        _wait(lambda: eng.stats().suppression_rules == 0)
        eng._emit(Alert(T0 + 2000 * NS, "beacon", "tcp", Severity.MEDIUM, "10.0.0.5", "93.184.216.36", "m"))  # noqa: SLF001
        assert len(sink) == 2
    finally:
        sync.close()
    assert not any(t.name == "suppression-sync" and t.is_alive() for t in threading.enumerate())


def _wait(cond, timeout=5.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return
        time.sleep(0.02)
    raise AssertionError("timeout")
