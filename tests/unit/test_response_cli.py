"""`netsentinel response`: 承認・却下・手動遮断・解除・緊急停止・安全確認(実 SQLite + 本物の responder Handler)。"""

from __future__ import annotations

import io
import sqlite3

import pytest
from response_helpers import FACTS, GATEWAY, LOCAL, Clock, HandlerClient, alert, responder_handler

from netsentinel.cli import response as cli
from netsentinel.cli.netsentinel import main as top
from netsentinel.response.manager import ResponseManager
from netsentinel.storage import SqlRepository, SqliteConnector

TOML = '''
[storage]
backend = "sqlite"
path = "{db}"
[response]
mode = "{mode}"
protect = ["198.51.100.250"]
'''


class Env:
    def __init__(self, tmp_path, mode="approve") -> None:
        self.db = tmp_path / "n.db"
        self.cfg = tmp_path / "n.toml"
        self.cfg.write_text(TOML.format(db=self.db, mode=mode))
        self.cfg.chmod(0o600)
        self.clock = Clock()
        self.handler, self.backend = responder_handler(self.clock)
        self.client = HandlerClient(self.handler)
        repo = SqlRepository(SqliteConnector(self.db))
        repo.migrate()
        self.repo = repo
        from netsentinel.config import load_config

        self.rcfg = load_config(self.cfg, {}).response
        self.mgr = ResponseManager(self.rcfg, repo, self.client, facts=lambda: FACTS, clock_ns=self.clock, start=False)

    def cli(self, *argv: str, who: str = "cli:tester") -> tuple[int, str]:
        out = io.StringIO()
        code = cli.main([argv[0], "-c", str(self.cfg), *argv[1:]], env={}, out=out, clock_ns=self.clock, client_factory=lambda c: self.client,
                        facts=lambda: FACTS, actor=lambda: who)
        return code, out.getvalue()

    def scan(self, src="203.0.113.9") -> None:
        self.mgr.on_alert(alert(src=src, ts=self.clock.ns))
        self.mgr.tick(self.clock.ns)


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.repo.close()


def test_status_and_list_show_pending(env) -> None:
    env.scan()
    code, out = env.cli("status")
    assert code == 0 and "モード: approve" in out and "pending 1" in out and "responder: 接続できます" in out
    code, out = env.cli("list")
    assert code == 0 and "pending\tin\t203.0.113.9" in out
    assert env.cli("list", "--status", "applied")[1] == ""


def test_approve_then_service_applies_and_show_has_the_audit_trail(env) -> None:
    env.scan()
    assert env.cli("approve", "1") == (0, "1: approved\n")
    assert env.backend.list() == []  # CLI は DB に書くだけ。適用はサービス
    env.clock.advance(2)
    env.mgr.tick(env.clock.ns)
    assert [e.addr for e in env.backend.list()] == ["203.0.113.9"]
    code, out = env.cli("show", "1")
    assert code == 0 and "applied" in out and "proposed" in out and "approved" in out and "cli:tester" in out
    assert "applied" in env.cli("audit")[1]


def test_reject_and_unblock(env) -> None:
    env.scan("203.0.113.9")
    env.scan("203.0.113.10")
    assert env.cli("reject", "1")[0] == 0
    env.cli("approve", "2")
    env.clock.advance(1)
    env.mgr.tick(env.clock.ns)
    assert env.cli("unblock", "2")[0] == 0
    env.clock.advance(1)
    env.mgr.tick(env.clock.ns)
    assert env.backend.list() == []
    assert "removed" in env.cli("list", "--all")[1] and "rejected" in env.cli("list", "--all")[1]


def test_bad_ids_and_states_are_reported_with_nonzero_exit(env) -> None:
    code, _ = env.cli("approve", "99")
    assert code == 1
    env.scan()
    assert env.cli("approve", "1", "99")[0] == 1  # 1 件は通り、1 件は失敗 → 終了コード 1
    assert env.cli("approve", "1")[0] == 1  # 二度目は、すでに approved
    assert env.cli("unblock", "1")[0] == 1  # 適用前
    assert env.cli("show", "99")[0] == 1


def test_manual_block_and_its_guards(env) -> None:
    code, out = env.cli("block", "198.51.100.5", "--dir", "out", "--ttl", "300", "--reason", "手動\x1b[31m")
    assert code == 0 and "approved" in out
    env.mgr.tick(env.clock.ns)
    assert [(e.direction, e.addr) for e in env.backend.list()] == [("out", "198.51.100.5")]
    for addr in (GATEWAY, "127.0.0.1", "198.51.100.250", "10.0.0.0/8", "bogus"):  # 最後の 2 つ以外にも、設定の protect が効く
        assert env.cli("block", addr, "--dir", "in")[0] == 1, addr
    with pytest.raises(SystemExit) as e:
        env.cli("block", "198.51.100.6")  # --dir は必須(argparse が終了コード 2 で止める)
    assert e.value.code == 2


def test_check_and_facts_need_no_database(tmp_path) -> None:
    e = Env(tmp_path)
    e.repo.close()
    e.db.unlink()
    assert e.cli("check", GATEWAY) == (1, f"遮断できません: 保護対象です({GATEWAY}/32)\n")
    assert e.cli("check", "198.51.100.250")[0] == 1 and "保護" in e.cli("check", "198.51.100.250")[1]
    assert e.cli("check", "8.8.8.8") == (0, "遮断できます\n")
    code, out = e.cli("facts")
    assert code == 0 and LOCAL in out and GATEWAY in out and "198.51.100.250" in out


def test_flush_is_an_emergency_stop_that_works_without_the_service(env) -> None:
    env.scan("203.0.113.9")
    env.scan("203.0.113.10")
    env.cli("approve", "1", "2")
    env.clock.advance(1)
    env.mgr.tick(env.clock.ns)
    assert len(env.backend.list()) == 2
    code, out = env.cli("flush")
    assert code == 0 and "2 件" in out and env.backend.list() == []
    assert {a.status for a in env.repo.query_actions()} == {"removed"} and "flush" in env.cli("audit")[1]
    env.client.down = True
    code, _ = env.cli("flush")
    assert code == 1


def test_flush_still_works_when_the_database_is_unreadable(env, tmp_path) -> None:
    env.scan()
    env.cli("approve", "1")
    env.mgr.tick(env.clock.ns)
    env.repo.close()
    sqlite3.connect(env.db).close()
    env.db.write_bytes(b"not a database" * 100)
    code, out = env.cli("flush")
    assert code == 0 and env.backend.list() == []


def test_old_schema_is_reported_not_crashed(tmp_path) -> None:
    e = Env(tmp_path)
    e.repo.close()
    e.db.unlink()
    r = SqlRepository(SqliteConnector(e.db))
    r.migrate()
    c = sqlite3.connect(e.db)
    c.executescript("DROP TABLE response_actions; DROP TABLE response_audit; DELETE FROM schema_migrations WHERE version = 3;")
    c.commit()
    code, _ = e.cli("list")
    assert code == 78


def test_no_storage_is_a_config_error(tmp_path) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text('[response]\nmode = "dry_run"\n')
    cfg.chmod(0o600)
    out = io.StringIO()
    assert cli.main(["list", "-c", str(cfg)], env={}, out=out, facts=lambda: FACTS) == 78


def test_terminal_output_is_sanitized(env) -> None:
    env.mgr.on_alert(alert(src="203.0.113.9", message="\x1b[2J\x07evil", ts=env.clock.ns))
    env.mgr.tick(env.clock.ns)
    out = env.cli("list")[1] + env.cli("show", "1")[1] + env.cli("audit")[1]
    assert "\x1b" not in out and "\x07" not in out


def test_top_level_dispatcher_knows_response(capsys) -> None:
    assert top(["--help"]) == 0 and "response" in capsys.readouterr().out
