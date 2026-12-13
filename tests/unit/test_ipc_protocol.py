"""IPC の「通信を伴わない」部分のテスト: control プロトコル、ソケット補助、設定の検証、agent の引数処理。"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from netsentinel.agent.app import build_config, build_parser
from netsentinel.core.errors import AgentError, IpcError
from netsentinel.core.models import InterfaceInfo, LinkType, OperState
from netsentinel.ipc import control as ctl
from netsentinel.ipc.control import AgentStatus, ErrorCode
from netsentinel.ipc.server import AgentConfig
from netsentinel.ipc.sockets import bind_listener, connect_seqpacket, peer_credentials

# ============ control: 要求のエンコード/デコード ============


def test_request_roundtrip() -> None:
    data = ctl.encode_request(7, "start", {"iface": "eth0", "snaplen": 128, "bpf_filter": None})
    request = ctl.decode_request(data)
    assert (request.id, request.cmd) == (7, "start")
    assert request.args == {"iface": "eth0", "snaplen": 128, "bpf_filter": None}


def test_request_args_default_to_empty() -> None:
    raw = json.dumps({"v": 1, "id": 1, "cmd": "ping"}).encode()
    assert ctl.decode_request(raw).args == {}


def test_non_ascii_is_preserved() -> None:
    data = ctl.encode_request(1, "start", {"iface": "eth0", "bpf_filter": "tcp  # テスト"})
    assert ctl.decode_request(data).args["bpf_filter"] == "tcp  # テスト"


def _req(**override: object) -> bytes:
    body: dict[str, object] = {"v": 1, "id": 1, "cmd": "ping", "args": {}}
    body.update(override)
    return json.dumps({k: v for k, v in body.items() if v is not ...}).encode()


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b"not json", ErrorCode.BAD_REQUEST),
        (b"\xff\xfe", ErrorCode.BAD_REQUEST),  # UTF-8 として不正
        (b"[]", ErrorCode.BAD_REQUEST),  # オブジェクトではない
        (b"null", ErrorCode.BAD_REQUEST),
        (b"", ErrorCode.BAD_REQUEST),
        (_req(v=2), ErrorCode.BAD_REQUEST),  # 未対応のバージョン
        (_req(v=...), ErrorCode.BAD_REQUEST),  # バージョンなし
        (_req(id=...), ErrorCode.BAD_REQUEST),
        (_req(id=-1), ErrorCode.BAD_REQUEST),
        (_req(id=True), ErrorCode.BAD_REQUEST),  # bool は整数として受け付けない
        (_req(id="1"), ErrorCode.BAD_REQUEST),
        (_req(id=1.5), ErrorCode.BAD_REQUEST),
        (_req(cmd=5), ErrorCode.BAD_REQUEST),
        (_req(cmd=...), ErrorCode.BAD_REQUEST),
        (_req(args=[1]), ErrorCode.BAD_REQUEST),
        (_req(args="x"), ErrorCode.BAD_REQUEST),
        (_req(cmd="shutdown"), ErrorCode.UNKNOWN_COMMAND),
        (_req(cmd="START"), ErrorCode.UNKNOWN_COMMAND),  # 大文字小文字は区別する
        (b"[" * 100_000, ErrorCode.BAD_REQUEST),  # 深すぎる入れ子(RecursionError を漏らさない)
        (b" " * (ctl.MAX_MESSAGE_BYTES + 1), ErrorCode.BAD_REQUEST),  # 大きすぎる
    ],
)
def test_decode_request_rejects_invalid(raw: bytes, code: str) -> None:
    with pytest.raises(AgentError) as info:
        ctl.decode_request(raw)
    assert info.value.code == code


@pytest.mark.parametrize(
    ("raw", "expected_id"),
    [
        (_req(id=42, cmd="shutdown"), 42),  # 未知のコマンド: id は有効なので、応答に載せる
        (_req(id=7, cmd=5), 7),
        (_req(id=9, args=[1]), 9),
        (_req(id=-1), 0),  # id 自体が不正なら 0
        (b"garbage", 0),
    ],
)
def test_request_errors_carry_the_request_id_when_known(raw: bytes, expected_id: int) -> None:
    with pytest.raises(ctl.RequestError) as info:
        ctl.decode_request(raw)
    assert info.value.request_id == expected_id


def test_encode_refuses_oversized_message() -> None:
    with pytest.raises(IpcError):
        ctl.encode_request(1, "start", {"iface": "x" * ctl.MAX_MESSAGE_BYTES})


# ============ control: 応答 ============


def test_response_roundtrip_ok_and_error() -> None:
    ok = ctl.decode_response(ctl.encode_ok(3, {"a": 1}))
    assert (ok.id, ok.ok, ok.result) == (3, True, {"a": 1})
    err = ctl.decode_response(ctl.encode_error(4, ErrorCode.NOT_ALLOWED, "だめ"))
    assert (err.id, err.ok, err.error_code, err.error_message) == (4, False, "not_allowed", "だめ")


@pytest.mark.parametrize(
    "raw",
    [
        b"garbage",
        json.dumps({"v": 1, "id": "x", "ok": True}).encode(),
        json.dumps({"v": 1, "id": 1, "ok": "yes"}).encode(),
        json.dumps({"v": 1, "id": 1, "ok": True, "result": []}).encode(),
        json.dumps({"v": 1, "id": 1, "ok": False}).encode(),
        json.dumps({"v": 1, "id": 1, "ok": False, "error": {"code": 5}}).encode(),
        json.dumps({"v": 9, "id": 1, "ok": True}).encode(),
    ],
)
def test_decode_response_rejects_malformed_as_ipc_error(raw: bytes) -> None:
    with pytest.raises(IpcError):
        ctl.decode_response(raw)


# ============ control: 引数の検証 ============


def test_argument_helpers() -> None:
    assert ctl.require_str({"iface": "eth0"}, "iface") == "eth0"
    assert ctl.optional_str({}, "f") is None
    assert ctl.optional_str({"f": None}, "f") is None
    assert ctl.optional_int({"n": 5}, "n") == 5
    assert ctl.optional_int({}, "n") is None


@pytest.mark.parametrize(
    "call",
    [
        lambda: ctl.require_str({}, "iface"),
        lambda: ctl.require_str({"iface": ""}, "iface"),
        lambda: ctl.require_str({"iface": 5}, "iface"),
        lambda: ctl.optional_str({"f": 5}, "f"),
        lambda: ctl.optional_int({"n": "5"}, "n"),
        lambda: ctl.optional_int({"n": True}, "n"),
        lambda: ctl.optional_int({"n": 1.0}, "n"),
        lambda: ctl.reject_unknown_args({"iface": "x", "extra": 1}, {"iface"}),
    ],
)
def test_argument_helpers_reject_bad_input(call) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(AgentError) as info:
        call()
    assert info.value.code == ErrorCode.BAD_REQUEST


# ============ 状態・インターフェースの直列化 ============


def test_status_roundtrip() -> None:
    status = AgentStatus(state="capturing", iface="eth0", snaplen=256, bpf_filter="tcp", frames_captured=10,
                         frames_sent=8, agent_drops=2, data_connected=True, stop_reason=None)
    assert AgentStatus.from_dict(json.loads(json.dumps(status.to_dict()))) == status


def test_status_from_bad_dict_is_ipc_error() -> None:
    with pytest.raises(IpcError):
        AgentStatus.from_dict({"state": "idle", "unknown_field": 1})


def test_interface_roundtrip() -> None:
    info = InterfaceInfo(name="wg0", index=5, admin_up=True, operstate=OperState.UNKNOWN, mtu=1420, mac=None,
                         is_loopback=False, is_virtual=True, link_type=LinkType.RAW_IP)
    entry = ctl.interface_from_dict(json.loads(json.dumps(ctl.interface_to_dict(info, allowed=True))))
    assert entry.info == info and entry.allowed is True


def test_interface_without_link_type_roundtrip() -> None:
    info = InterfaceInfo(name="ib0", index=7, admin_up=False, operstate=OperState.DOWN, mtu=None, mac=None,
                         is_loopback=False, is_virtual=False, link_type=None)
    assert ctl.interface_from_dict(ctl.interface_to_dict(info, allowed=False)).info == info


@pytest.mark.parametrize("broken", [{}, {"name": "x"}, {"link_type": 424242}])
def test_interface_from_bad_dict(broken: dict) -> None:
    with pytest.raises(IpcError):
        ctl.interface_from_dict(broken)


# ============ ソケット補助 ============


def test_bind_listener_sets_permissions_and_creates_directory(run_dir: Path) -> None:
    path = run_dir / "sub" / "x.sock"
    sock = bind_listener(path)
    try:
        assert stat.S_IMODE(path.stat().st_mode) == 0o660
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o750
        assert stat.S_ISSOCK(path.stat().st_mode)
    finally:
        sock.close()


def test_bind_listener_replaces_stale_socket(run_dir: Path) -> None:
    path = run_dir / "x.sock"
    bind_listener(path).close()  # close しても、ソケットファイルは残る(異常終了の再現)
    assert path.exists()
    sock = bind_listener(path)  # ゴミを消して作り直せる
    sock.close()


def test_bind_listener_refuses_when_another_agent_is_alive(run_dir: Path) -> None:
    path = run_dir / "x.sock"
    live = bind_listener(path)
    try:
        with pytest.raises(IpcError, match="すでに動いています"):
            bind_listener(path)
    finally:
        live.close()


def test_bind_listener_refuses_to_overwrite_regular_file(run_dir: Path) -> None:
    path = run_dir / "x.sock"
    path.write_text("大事なファイル")
    with pytest.raises(IpcError, match="ソケットではない"):
        bind_listener(path)
    assert path.read_text() == "大事なファイル"


def test_bind_listener_reports_too_long_path(run_dir: Path) -> None:
    long_dir = run_dir / ("d" * 60) / ("e" * 60)
    with pytest.raises(IpcError, match="長すぎ"):
        bind_listener(long_dir / "x.sock")


def test_connect_failure_is_ipc_error(run_dir: Path) -> None:
    with pytest.raises(IpcError, match="agent に接続できません"):
        connect_seqpacket(run_dir / "missing.sock", timeout=1.0)


def test_peer_credentials_report_our_own_uid(run_dir: Path) -> None:
    path = run_dir / "x.sock"
    listener = bind_listener(path)
    client = connect_seqpacket(path, timeout=1.0)
    conn, _ = listener.accept()
    try:
        _pid, uid, _gid = peer_credentials(conn)
        assert uid == os.geteuid()
    finally:
        conn.close()
        client.close()
        listener.close()


def test_seqpacket_preserves_message_boundaries(run_dir: Path) -> None:
    """control/data の前提: 送った1通が、そのまま1通として届く(読み出しの切れ目を気にしなくてよい)。"""
    path = run_dir / "x.sock"
    listener = bind_listener(path)
    client = connect_seqpacket(path, timeout=1.0)
    conn, _ = listener.accept()
    try:
        client.send(b"first")
        client.send(b"second-longer")
        assert conn.recv(4096) == b"first"
        assert conn.recv(4096) == b"second-longer"
    finally:
        conn.close()
        client.close()
        listener.close()


# ============ AgentConfig の検証 ============

BASE = dict(run_dir=Path("/tmp/x"), allowed_interfaces=frozenset({"eth0"}), allowed_uids=frozenset({1000}))


@pytest.mark.parametrize(
    "override",
    [
        {"allowed_interfaces": frozenset()},
        {"allowed_uids": frozenset()},
        {"default_snaplen": 13},
        {"default_snaplen": 512, "max_snaplen": 256},
        {"max_snaplen": 65536},
        {"queue_frames": 0},
        {"batch_max_frames": 0},
        {"batch_max_bytes": 100},
        {"batch_max_bytes": 10**7},
        {"batch_max_delay_s": -1.0},
        {"poll_interval_s": 0},
    ],
)
def test_agent_config_rejects_invalid(override: dict) -> None:
    with pytest.raises(ValueError):
        AgentConfig(**{**BASE, **override})


def test_agent_config_paths() -> None:
    config = AgentConfig(**BASE)
    assert config.control_path == Path("/tmp/x/control.sock")
    assert config.data_path == Path("/tmp/x/data.sock")


# ============ agent の引数 → 設定 ============


def _config(argv: list[str], env: dict[str, str], euid: int) -> AgentConfig:
    return build_config(build_parser().parse_args(argv), env, euid)


def test_agent_requires_explicit_interface_allowlist() -> None:
    with pytest.raises(ValueError, match="--allow"):
        _config([], {}, 1000)


def test_agent_defaults_to_the_user_who_ran_sudo() -> None:
    config = _config(["--allow", "eth0", "--allow", "lo"], {"SUDO_UID": "1000", "SUDO_GID": "1001"}, euid=0)
    assert config.allowed_interfaces == {"eth0", "lo"}
    assert config.allowed_uids == {1000}
    assert (config.socket_uid, config.socket_gid) == (1000, 1001)


def test_sudo_variables_are_ignored_when_not_root() -> None:
    """root でない場合、環境変数の SUDO_UID は誰でも設定できるので信用しない。"""
    config = _config(["--allow", "eth0"], {"SUDO_UID": "0", "SUDO_GID": "0"}, euid=1000)
    assert config.allowed_uids == {1000}
    assert (config.socket_uid, config.socket_gid) == (None, None)


def test_agent_without_sudo_allows_only_itself() -> None:
    config = _config(["--allow", "eth0"], {}, euid=0)
    assert config.allowed_uids == {0}
    assert config.socket_uid is None


@pytest.mark.parametrize("value", ["abc", "", "-1", "１０００", "1000x"])
def test_garbage_sudo_uid_is_ignored(value: str) -> None:
    config = _config(["--allow", "eth0"], {"SUDO_UID": value}, euid=0)
    assert config.allowed_uids == {0}


def test_explicit_options_override_defaults() -> None:
    config = _config(["--allow", "eth0", "--allow-uid", "5", "--allow-uid", "6", "--socket-uid", "7",
                      "--socket-gid", "8", "--max-snaplen", "1500", "--run-dir", "/x"],
                     {"SUDO_UID": "1000", "SUDO_GID": "1000"}, euid=0)
    assert config.allowed_uids == {5, 6}
    assert (config.socket_uid, config.socket_gid) == (7, 8)
    assert config.max_snaplen == 1500 and config.run_dir == Path("/x")


def test_invalid_numbers_are_reported_as_value_error() -> None:
    with pytest.raises(ValueError):
        _config(["--allow", "eth0", "--default-snaplen", "5"], {}, 1000)


def test_failed_bind_does_not_leave_a_socket_file_behind(run_dir: Path) -> None:
    long_path = run_dir / ("d" * 120) / "x.sock"
    with pytest.raises(IpcError):
        bind_listener(long_path)
    assert not any(run_dir.rglob("*.sock"))
