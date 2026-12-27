"""agent と core が、相手を「ユーザー名」で指定して互いを確かめられること(R1-1 の回帰テスト)。

不具合: agent のユニットが --allow-uid 1000 固定で、手順で作る core のユーザーは別の uid になる。
core も、別ユーザーの agent を [agent] uids の指定なしには信用しない。両方とも uid が環境ごとに違うので、名前で指定する。
"""

from __future__ import annotations

import io
import json
import os
import pwd
import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import wait_for
from test_service import QUIET, start_service

from netsentinel.agent.app import build_config, build_parser, main as agent_main
from netsentinel.cli.netsentinel import main as netsentinel_main
from netsentinel.config import parse_config
from netsentinel.config.schema import AgentSection, AppConfig, ServiceSection
from netsentinel.core import users as users_mod
from netsentinel.core.errors import ConfigError, IpcError
from netsentinel.core.users import resolve_user_uids
from netsentinel.responder.app import build_config as responder_config, build_parser as responder_parser, main as responder_main
from netsentinel.ipc.client import IpcFrameSource
from netsentinel.service.runner import Service

SRC_DIR = Path(__file__).resolve().parents[2] / "src"
ME = pwd.getpwuid(os.geteuid()).pw_name
MISSING = "ns-no-such-user"


def other_user() -> str:
    """このテストを動かしているユーザーとは違う、実在するユーザー。"""
    for name in ("nobody", "daemon", "bin"):
        try:
            if pwd.getpwnam(name).pw_uid != os.geteuid():
                return name
        except KeyError:
            continue
    pytest.skip("別のユーザーが無い")


def fake_passwd(monkeypatch: pytest.MonkeyPatch, table: dict[str, int]) -> None:
    def getpwnam(name: str):
        return pwd.struct_passwd((name, "x", table[name], 0, "", "/", "/usr/sbin/nologin"))

    monkeypatch.setattr(users_mod.pwd, "getpwnam", getpwnam)


def agent_config(*argv: str, env: dict[str, str] | None = None, euid: int = 500):
    return build_config(build_parser().parse_args(["--allow", "eth0", *argv]), env or {}, euid)


# ============ 名前の解決 ============


@pytest.mark.parametrize("uid", [995, 412, 61234])
def test_names_are_resolved_to_whatever_uid_the_system_uses(monkeypatch, uid: int) -> None:
    fake_passwd(monkeypatch, {"netsentinel": uid})
    assert resolve_user_uids(["netsentinel"]) == {uid}


@pytest.mark.parametrize("name", [MISSING, "", "1000", "a\0b"])
def test_unknown_or_malformed_names_are_errors(name: str) -> None:
    with pytest.raises(ValueError, match="ユーザー"):
        resolve_user_uids([name])


# ============ agent 側 ============


def test_agent_allow_user_allows_exactly_that_user(monkeypatch) -> None:
    fake_passwd(monkeypatch, {"netsentinel": 995})
    assert agent_config("--allow-user", "netsentinel").allowed_uids == {995}  # 自分(500)は足さない


def test_agent_allow_user_ignores_the_sudo_default(monkeypatch) -> None:
    fake_passwd(monkeypatch, {"netsentinel": 995})
    config = agent_config("--allow-user", "netsentinel", env={"SUDO_UID": "1000", "SUDO_GID": "1000"}, euid=0)
    assert config.allowed_uids == {995}


def test_agent_combines_numeric_and_named_entries(monkeypatch) -> None:
    fake_passwd(monkeypatch, {"a": 10, "b": 11})
    assert agent_config("--allow-uid", "5", "--allow-user", "a", "--allow-user", "b").allowed_uids == {5, 10, 11}


def test_agent_exits_without_opening_sockets_for_an_unknown_user(tmp_path, capsys) -> None:
    run_dir = tmp_path / "run"
    assert agent_main(["--run-dir", str(run_dir), "--allow", "lo", "--allow-user", MISSING]) == 2
    assert MISSING in capsys.readouterr().err
    assert not run_dir.exists()


def test_agent_accepts_the_named_user_and_rejects_others(make_env) -> None:
    env = make_env(allowed_uids=resolve_user_uids([ME]))
    env.source.control.ping()


def test_agent_rejects_a_user_that_was_not_named(make_env) -> None:
    env = make_env(allowed_uids=resolve_user_uids([other_user()]))
    with pytest.raises(IpcError):
        env.source.control.ping()


# ============ responder 側 ============


def responder_allowed(*argv: str, env: dict[str, str] | None = None, euid: int = 500) -> frozenset[int]:
    return responder_config(responder_parser().parse_args(list(argv)), env or {}, euid).allowed_uids


def test_responder_allow_user_allows_exactly_that_user(monkeypatch) -> None:
    fake_passwd(monkeypatch, {"netsentinel": 995})
    assert responder_allowed("--allow-user", "netsentinel") == {995}
    assert responder_allowed("--allow-user", "netsentinel", env={"SUDO_UID": "1000"}, euid=0) == {995}
    assert responder_allowed("--allow-uid", "5", "--allow-user", "netsentinel") == {5, 995}
    assert responder_allowed() == {500}  # 指定なし = これまでどおり(開発用)
    assert responder_allowed(env={"SUDO_UID": "1000"}, euid=0) == {1000}


def test_responder_exits_before_touching_anything_for_an_unknown_user(tmp_path, capsys) -> None:
    sock = tmp_path / "run" / "responder.sock"
    assert responder_main(["--socket", str(sock), "--allow-user", MISSING, "--fake-backend"]) == 2
    assert MISSING in capsys.readouterr().err
    assert not sock.parent.exists()


# ============ core 側 ============


def test_core_trusts_exactly_the_named_and_numbered_agents(monkeypatch) -> None:
    fake_passwd(monkeypatch, {"netsentinel-agent": 996})
    assert AgentSection(users=("netsentinel-agent",)).trusted_uids() == {996}
    assert AgentSection(uids=(5,)).trusted_uids() == {5}  # 数値の指定はそのまま使える
    assert AgentSection(uids=(5,), users=("netsentinel-agent",)).trusted_uids() == {5, 996}
    assert AgentSection().trusted_uids() is None  # 指定なし = これまでどおり(root と自分自身)


def test_core_config_accepts_users_and_rejects_bad_values() -> None:
    assert parse_config('[agent]\nusers = ["netsentinel-agent"]').agent.users == ("netsentinel-agent",)
    for text in ('[agent]\nusers = "netsentinel-agent"', '[agent]\nusers = [996]', '[agent]\nusers = [""]'):
        with pytest.raises(ConfigError):
            parse_config(text)


def core_config(run_dir: Path, **agent) -> AppConfig:
    section = AgentSection(run_dir=run_dir, iface="fake0", reconnect_initial_s=0.05, reconnect_max_s=0.2, **agent)
    return AppConfig(agent=section, logging=QUIET, service=ServiceSection(tick_interval_s=0.1))


def test_core_service_connects_to_an_agent_named_in_users(make_env) -> None:
    env = make_env(connect=False)
    svc = Service(core_config(env.run_dir, users=(ME,)), install_signals=False)
    thread, result = start_service(svc)
    try:
        assert wait_for(lambda: len(env.requests) == 1, timeout=10)  # agent にキャプチャの開始を頼めた
    finally:
        svc.request_stop()
        thread.join(15)
    assert result == [0]


def test_core_service_does_not_use_an_agent_it_was_not_told_to_trust(make_env) -> None:
    env = make_env(connect=False)
    svc = Service(core_config(env.run_dir, users=(other_user(),)), install_signals=False)
    thread, _ = start_service(svc)
    try:
        assert not wait_for(lambda: env.requests, timeout=1.0)
    finally:
        svc.request_stop()
        thread.join(15)


def test_core_service_reports_an_unknown_agent_user_as_a_config_error(tmp_path) -> None:
    with pytest.raises(ConfigError, match=MISSING):
        Service(core_config(tmp_path, users=(MISSING,)), install_signals=False).run()


def test_config_check_reports_an_unknown_agent_user(tmp_path, capsys) -> None:
    path = tmp_path / "netsentinel.toml"
    path.write_text(f'[agent]\nusers = ["{MISSING}"]\n', encoding="utf-8")
    assert netsentinel_main(["config", "check", "-c", str(path)]) == 78
    assert MISSING in capsys.readouterr().err


# ============ 別々の一般ユーザーで動く agent と core(本番と同じ形) ============

CORE_SCRIPT = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from netsentinel.config.schema import AgentSection
from netsentinel.core.errors import IpcError
from netsentinel.ipc.client import IpcFrameSource

try:
    uids = AgentSection(users=(sys.argv[3],)).trusted_uids()
    with IpcFrameSource(Path(sys.argv[2]), iface_resolver=None, agent_uids=uids) as source:
        source.control.ping()
    print(json.dumps({"connected": True}))
except IpcError as exc:
    print(json.dumps({"connected": False, "error": str(exc)}))
"""


def as_user(name: str, group: str) -> list[str]:
    return ["setpriv", f"--reuid={name}", f"--regid={group}", "--clear-groups"]


@pytest.fixture
def two_user_agent(run_dir: Path):
    """agent を daemon、許可する core を nobody として、別プロセスで起動する(ソケットのグループは共通)。"""
    if os.geteuid() != 0 or shutil.which("setpriv") is None:
        pytest.skip("root と setpriv が必要")
    group = "nogroup"
    os.chmod(run_dir, 0o711)
    sockets = run_dir / "sock"
    sockets.mkdir(mode=0o750)
    shutil.chown(sockets, "daemon", group)
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(SRC_DIR), "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.Popen(
        [*as_user("daemon", group), sys.executable, "-m", "netsentinel.agent", "--run-dir", str(sockets),
         "--allow", "lo", "--allow-user", "nobody"], env=env, stderr=subprocess.PIPE, text=True)
    try:
        assert wait_for(lambda: (sockets / "control.sock").exists() and (sockets / "data.sock").exists(), timeout=10)

        def core(user: str, trusted_agent: str) -> dict:
            result = subprocess.run(
                [*as_user(user, group), sys.executable, "-c", CORE_SCRIPT, str(SRC_DIR), str(sockets), trusted_agent],
                capture_output=True, text=True, timeout=30, env=env)
            assert result.returncode == 0, result.stderr
            return json.loads(result.stdout)

        yield core
    finally:
        proc.terminate()
        proc.communicate(timeout=10)


def test_separate_unprivileged_users_connect_when_both_sides_name_each_other(two_user_agent) -> None:
    assert two_user_agent("nobody", "daemon") == {"connected": True}


def test_agent_refuses_a_third_user_even_in_the_socket_group(two_user_agent) -> None:
    assert two_user_agent("bin", "daemon")["connected"] is False


def test_core_refuses_an_agent_running_as_another_user(two_user_agent) -> None:
    result = two_user_agent("nobody", "bin")
    assert result["connected"] is False and "想定外のユーザー" in result["error"]
