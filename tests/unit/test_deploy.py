"""deploy/ の配布物が、コードとずれていないことの検査(systemd ユニット・設定の例)。"""

from __future__ import annotations

import pwd
import re
import shlex
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from netsentinel.agent.app import build_config, build_parser
from netsentinel.cli.service_cmd import EX_CONFIG
from netsentinel.config import example_toml, parse_config
from netsentinel.config.schema import AppConfig
from netsentinel.core import users as users_mod

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"


def unit(name: str) -> dict[str, list[str]]:
    """ユニットファイルの `キー=値` を、(セクションを問わず)キー → 値のリストにする。"""
    out: dict[str, list[str]] = {}
    for line in (DEPLOY / name).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "[")) or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out.setdefault(k, []).append(v)
    return out


def test_sample_toml_is_the_built_in_example_plus_the_agent_user() -> None:
    text = (DEPLOY / "netsentinel.toml").read_text(encoding="utf-8")
    default_line, deploy_line = "users = []", 'users = ["netsentinel-agent"]'
    assert example_toml().count(default_line) == 1
    # 違いは agent のユーザーの 1 行だけ(コードの例を変えたら、deploy も更新する)
    assert [ln.split("#")[0].rstrip() for ln in text.splitlines()] == [
        ln.split("#")[0].rstrip() for ln in example_toml().replace(default_line, deploy_line).splitlines()]
    default = AppConfig()
    default = replace(default, storage=replace(default.storage, backend="sqlite"))  # 出荷時は SQLite に保存する
    assert parse_config(example_toml()) == default  # ほかの例の値は、既定値と同じ
    assert parse_config(text) == replace(default, agent=replace(default.agent, users=("netsentinel-agent",)))


def test_core_unit_is_unprivileged_and_hardened() -> None:
    u = unit("netsentinel.service")
    assert u["User"] == ["netsentinel"] and u["Group"] == ["netsentinel"]  # root で動かさない
    assert u["CapabilityBoundingSet"] == [""] and u["AmbientCapabilities"] == [""]  # capabilities なし(CAP_NET_RAW は agent だけ)
    assert u["NoNewPrivileges"] == ["yes"] and u["ProtectSystem"] == ["strict"] and u["MemoryDenyWriteExecute"] == ["yes"]
    assert "AF_PACKET" not in u["RestrictAddressFamilies"][0]  # core は生ソケットを開かない
    assert set(u["RestrictAddressFamilies"][0].split()) == {"AF_UNIX", "AF_INET", "AF_INET6"}
    assert u["UMask"] == ["0077"]


def test_core_unit_uses_notify_watchdog_and_does_not_restart_on_config_errors() -> None:
    u = unit("netsentinel.service")
    assert u["Type"] == ["notify"] and u["NotifyAccess"] == ["main"]
    assert int(u["WatchdogSec"][0]) >= 10  # tick(既定 1 秒)より十分長い
    assert u["RestartPreventExitStatus"] == [str(EX_CONFIG)]  # コードの終了コードと一致
    assert u["Restart"] == ["on-failure"]
    assert int(u["TimeoutStopSec"][0]) > AppConfig().service.shutdown_timeout_s  # 停止処理(残りの保存)を待てる


def test_core_unit_runs_the_run_subcommand_with_the_installed_config() -> None:
    u = unit("netsentinel.service")
    cmd = u["ExecStart"][0]
    assert "netsentinel.cli.netsentinel run" in cmd and "/etc/netsentinel/netsentinel.toml" in cmd
    assert u["EnvironmentFile"] == ["-/etc/netsentinel/netsentinel.env"]  # DSN(秘密)は設定ファイルではなく、ここ
    assert unit("netsentinel.service")["Wants"] == ["netsentinel-agent.service"]  # Requires ではない: agent が落ちても core は止まらない


def test_units_agree_on_the_runtime_directory_and_group() -> None:
    agent, core = unit("netsentinel-agent.service"), unit("netsentinel.service")
    assert agent["Group"] == core["Group"] == ["netsentinel"]  # core は agent のソケット(0750 / netsentinel グループ)に入れる
    assert AppConfig().agent.run_dir == Path("/run") / agent["RuntimeDirectory"][0]


def test_agent_unit_still_has_only_cap_net_raw() -> None:
    a = unit("netsentinel-agent.service")
    assert a["AmbientCapabilities"] == ["CAP_NET_RAW"] and a["CapabilityBoundingSet"] == ["CAP_NET_RAW"]


def test_responder_unit_has_only_cap_net_admin_and_no_ip_sockets() -> None:
    r = unit("netsentinel-responder.service")
    assert r["AmbientCapabilities"] == ["CAP_NET_ADMIN"] and r["CapabilityBoundingSet"] == ["CAP_NET_ADMIN"]  # CAP_NET_RAW も root も持たない
    assert r["User"] == ["netsentinel-responder"] and r["NoNewPrivileges"] == ["yes"]
    assert set(r["RestrictAddressFamilies"][0].split()) == {"AF_UNIX", "AF_NETLINK"}  # TCP/UDP は開けない・生パケットも開けない
    assert "PrivateNetwork" not in r  # ホストの nftables を操作する
    assert r["ProtectSystem"] == ["strict"] and r["MemoryDenyWriteExecute"] == ["yes"] and r["UMask"] == ["0077"]


def test_responder_unit_agrees_with_core_on_group_socket_and_limits() -> None:
    from netsentinel.response.config import ResponseConfig
    from netsentinel.responder.app import DEFAULT_SOCKET
    r, core = unit("netsentinel-responder.service"), unit("netsentinel.service")
    assert r["Group"] == core["Group"] == ["netsentinel"]  # core はソケットのあるディレクトリ(0750 / netsentinel グループ)に入れる
    assert ResponseConfig().socket == str(DEFAULT_SOCKET) == "/run/" + r["RuntimeDirectory"][0] + "/responder.sock"
    text = (DEPLOY / "netsentinel-responder.service").read_text(encoding="utf-8")
    cmd = " ".join(text.split("ExecStart=", 1)[1].split("\n\n", 1)[0].replace("\\\n", " ").split()).split(" Restart=")[0]  # 行継続を畳む
    assert "-m netsentinel.responder" in cmd and "--allow-user" in cmd and "--protect" in cmd  # 接続相手と守る対象を、明示している
    assert "--fake-backend" not in cmd and "--remove-table-on-exit" not in cmd  # 本番のユニットに、検証用の指定を入れない
    assert "responder" not in core["ExecStart"][0]  # core は responder を起動しない(別ユニット)
    assert core["CapabilityBoundingSet"] == [""]  # core は、responder と連携しても特権を持たない


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze が無い")
def test_systemd_analyze_accepts_the_unit_syntax(tmp_path) -> None:
    for name in ("netsentinel.service", "netsentinel-agent.service", "netsentinel-responder.service"):
        copy = tmp_path / name
        copy.write_text((DEPLOY / name).read_text(encoding="utf-8"))
        proc = subprocess.run(["systemd-analyze", "verify", str(copy)], capture_output=True, text=True, timeout=30, check=False)
        # 実行ファイルが、この環境に無い(/opt/netsentinel/venv)ことだけは、無視する。それ以外の指摘(未知のキー、値の誤り)は失敗
        problems = [ln for ln in (proc.stdout + proc.stderr).splitlines()
                    if ln.strip() and "is not executable" not in ln and "No such file" not in ln]
        assert not problems, problems


def test_units_have_a_memory_safety_net_well_above_the_documented_peak() -> None:
    """安全網(MemoryMax)は、ふつうには届かない高さにする(docs/install.md の最悪値: core 約 220 MB・agent 約 46 MB の 2 倍以上)。"""
    def mb(v: str) -> int:
        assert v.endswith("M")
        return int(v[:-1])

    core, agent = unit("netsentinel.service"), unit("netsentinel-agent.service")
    assert 440 <= mb(core["MemoryMax"][0]) <= 1000 and mb(core["MemoryHigh"][0]) < mb(core["MemoryMax"][0])
    assert 100 <= mb(agent["MemoryMax"][0]) <= 300 and mb(agent["MemoryHigh"][0]) < mb(agent["MemoryMax"][0])
    assert core["Restart"] == ["on-failure"]  # 上限で止められたら、戻す(履歴は DB から読み戻される)


# ---------------- agent と core が、互いを許可していること(R1-1) ----------------


def agent_unit_args():
    text = (DEPLOY / "netsentinel-agent.service").read_text(encoding="utf-8")
    command = text.split("ExecStart=", 1)[1].split("\nRestart=", 1)[0].replace("\\\n", " ")
    argv = shlex.split(command)
    return build_parser().parse_args(argv[argv.index("netsentinel.agent") + 1:])


def test_agent_unit_allows_the_user_that_runs_the_core_by_name() -> None:
    args = agent_unit_args()
    assert args.allow_user == unit("netsentinel.service")["User"]
    assert args.allow_uid == []  # 環境ごとに違う数値を、ユニットに書かない


def test_sample_toml_trusts_the_user_that_runs_the_agent_by_name() -> None:
    agent = parse_config((DEPLOY / "netsentinel.toml").read_text(encoding="utf-8")).agent
    assert list(agent.users) == unit("netsentinel-agent.service")["User"]
    assert agent.uids == ()


@pytest.mark.parametrize(("core_uid", "agent_uid"), [(995, 996), (412, 977), (61001, 201)])
def test_units_and_toml_accept_each_other_whatever_uids_the_system_assigns(monkeypatch, core_uid: int, agent_uid: int) -> None:
    table = {unit("netsentinel.service")["User"][0]: core_uid, unit("netsentinel-agent.service")["User"][0]: agent_uid}
    monkeypatch.setattr(users_mod.pwd, "getpwnam",
                        lambda n: pwd.struct_passwd((n, "x", table[n], 0, "", "/", "/usr/sbin/nologin")))
    assert build_config(agent_unit_args(), {}, agent_uid).allowed_uids == {core_uid}
    assert parse_config((DEPLOY / "netsentinel.toml").read_text(encoding="utf-8")).agent.trusted_uids() == {agent_uid}


def install_doc() -> str:
    return (ROOT / "docs" / "install.md").read_text(encoding="utf-8")


def test_install_guide_creates_the_users_the_units_run_as() -> None:
    created = {line.split("#")[0].split()[-1]: line.split("#")[0].split()
               for line in install_doc().splitlines() if line.startswith("sudo useradd")}
    for name in ("netsentinel.service", "netsentinel-agent.service"):
        u = unit(name)
        words = created[u["User"][0]]
        assert words[words.index("-g") + 1] == u["Group"][0]


def test_install_guide_describes_the_same_permission_settings_as_the_files() -> None:
    doc = install_doc()
    core_user, agent_user = unit("netsentinel.service")["User"][0], unit("netsentinel-agent.service")["User"][0]
    assert f"--allow-user {core_user}" in doc
    assert f'users = ["{agent_user}"]' in doc
    assert not re.search(r"--allow-uid\s+\d", doc)  # 固定の番号を書かせない
    small = doc.split("## 5.", 1)[1].split("## 6.", 1)[0]
    assert f'users = ["{agent_user}"]' in small  # 小型プロファイルの手順でも、この指定が抜けない


# ---------------- responder が、core のユーザーを名前で許可していること(R1) ----------------


def test_responder_unit_allows_the_user_that_runs_the_core_by_name() -> None:
    from netsentinel.responder.app import build_parser as responder_parser

    text = (DEPLOY / "netsentinel-responder.service").read_text(encoding="utf-8")
    argv = shlex.split(text.split("ExecStart=", 1)[1].split("\nRestart=", 1)[0].replace("\\\n", " "))
    args = responder_parser().parse_args(argv[argv.index("netsentinel.responder") + 1:])
    assert args.allow_user == unit("netsentinel.service")["User"]
    assert args.allow_uid == []
    assert unit("netsentinel-responder.service")["RestartPreventExitStatus"] == ["2"]  # 無いユーザー名で再起動を繰り返さない


def test_response_guide_does_not_ask_for_uid_numbers() -> None:
    doc = (ROOT / "docs" / "response.md").read_text(encoding="utf-8")
    core_user = unit("netsentinel.service")["User"][0]
    assert f"--allow-user {core_user}" in doc
    assert not re.search(r"--allow-uid\s+\d", doc)
    created = [line.split("#")[0].split() for line in doc.splitlines() if line.startswith("sudo useradd")]
    r = unit("netsentinel-responder.service")
    assert any(w[-1] == r["User"][0] and w[w.index("-g") + 1] == r["Group"][0] for w in created)
