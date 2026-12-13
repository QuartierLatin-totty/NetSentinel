"""実カーネル(lo)+ 実プロセスでの IPC の端から端までのテスト。

  1. プロセス内の agent + 実際の AfPacketEngine(フィルタ式が control を通って BPF になるまで)
  2. 別プロセスで `python -m netsentinel.agent` を起動(シグナルでの終了、ソケットの後始末も)
  3. 権限分離の実証: 特権の agent と、非特権ユーザー(nobody)で動く core
  4. 権限のない環境では、permission_denied が core まで正しく伝わること

CAP_NET_RAW が要るものは、権限がなければ自動で skip される。
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from capture_env import can_capture_on_lo, requires_capture
from conftest import wait_for

from netsentinel.agent.app import make_engine
from netsentinel.capture.interfaces_list import list_interfaces
from netsentinel.core.errors import AgentError
from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.ipc.client import IpcFrameSource
from netsentinel.ipc.control import ErrorCode

SRC_DIR = Path(__file__).resolve().parents[2] / "src"


def send_udp(payload_len: int, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
        tx.sendto(b"A" * payload_len, ("127.0.0.1", port))


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def collect_frames(source: IpcFrameSource, count: int, timeout: float = 5.0) -> list[RawFrame]:
    frames: list[RawFrame] = []
    deadline = time.monotonic() + timeout
    while len(frames) < count and time.monotonic() < deadline:
        batch = source.recv_batch(timeout=0.1)
        if batch is not None:
            frames.extend(batch.frames)
    return frames


# ============ 1. プロセス内の agent + 実エンジン ============


@requires_capture
def test_real_capture_through_ipc_with_bpf_filter(make_env) -> None:
    env = make_env(make_engine, allowed_interfaces=frozenset({"lo"}), iface_resolver=None, max_snaplen=2048)
    port, other = free_udp_port(), free_udp_port()
    env.source.start("lo", snaplen=64, bpf_filter=f"udp port {port}")

    send_udp(400, other)  # フィルタに合わない
    send_udp(400, port)  # 合う
    frames = collect_frames(env.source, 2)
    time.sleep(0.2)  # 合わないフレームが遅れて届かないことの確認
    frames += collect_frames(env.source, 1, timeout=0.3)
    status = env.source.stop()

    assert len(frames) == 2  # 同じパケットの OUT と IN の2つだけ。other 宛ては1つも来ない
    assert {f.direction for f in frames} == {Direction.OUT, Direction.IN}
    for f in frames:
        assert f.iface == "lo" and f.ifindex == socket.if_nametoindex("lo")  # 名前は core 側で解決
        assert f.link_type is LinkType.ETHERNET
        assert f.cap_len == 64 and f.wire_len == 14 + 20 + 8 + 400  # snaplen で切られても元の長さは保たれる
        assert int.from_bytes(f.data[36:38], "big") == port
    assert status.bpf_filter == f"udp port {port}" and status.kernel_drops == 0


@requires_capture
def test_invalid_filter_is_reported_by_the_agent(make_env) -> None:
    env = make_env(make_engine, allowed_interfaces=frozenset({"lo"}))
    with pytest.raises(AgentError) as exc:
        env.source.start("lo", bpf_filter="tcp port abc")
    assert exc.value.code == ErrorCode.INVALID_FILTER
    assert "ポート番号" in exc.value.message
    assert env.source.control.status().state == "idle"


@requires_capture
def test_real_list_interfaces_marks_only_allowed_ones(make_env) -> None:
    env = make_env(make_engine, allowed_interfaces=frozenset({"lo"}), interface_lister=list_interfaces)
    interfaces = {i.info.name: i for i in env.source.control.list_interfaces()}
    assert interfaces["lo"].allowed and interfaces["lo"].info.is_loopback and interfaces["lo"].info.capturable
    assert all(not i.allowed for name, i in interfaces.items() if name != "lo")


# ============ 2. 別プロセスの agent ============


@pytest.fixture
def start_agent(run_dir: Path) -> Iterator[Callable[..., subprocess.Popen]]:
    procs: list[subprocess.Popen] = []

    def start(*extra: str, directory: Path | None = None, wait_ready: bool = True) -> subprocess.Popen:
        directory = directory or run_dir
        env = {**os.environ, "PYTHONPATH": str(SRC_DIR), "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.Popen(
            [sys.executable, "-m", "netsentinel.agent", "--run-dir", str(directory), "--log-level", "WARNING", *extra],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        procs.append(proc)
        if wait_ready:
            ready = wait_for(lambda: (directory / "control.sock").exists() or proc.poll() is not None, timeout=15)
            assert ready and proc.poll() is None, f"agent が起動しませんでした: {proc.stderr.read() if proc.poll() is not None else ''}"
        return proc

    yield start
    for proc in procs:
        if proc.poll() is None:
            proc.kill()
        proc.wait(5)
        proc.stdout.close()
        proc.stderr.close()


def terminate(proc: subprocess.Popen, sig: int = signal.SIGTERM) -> int:
    proc.send_signal(sig)
    return proc.wait(15)


def test_agent_without_allowlist_refuses_to_start(start_agent) -> None:
    proc = start_agent(wait_ready=False)
    assert proc.wait(15) == 2
    assert "--allow" in proc.stderr.read()


def test_second_agent_on_same_run_dir_exits_with_error(start_agent) -> None:
    first = start_agent("--allow", "lo", "--allow-uid", str(os.geteuid()))
    second = start_agent("--allow", "lo", "--allow-uid", str(os.geteuid()), wait_ready=False)
    assert second.wait(15) == 1
    assert "すでに動いています" in second.stderr.read()
    assert first.poll() is None  # 先に動いていた agent は無傷


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_agent_process_exits_cleanly_on_signal_and_removes_sockets(start_agent, run_dir: Path, sig: int) -> None:
    proc = start_agent("--allow", "lo", "--allow-uid", str(os.geteuid()))
    assert (run_dir / "control.sock").exists() and (run_dir / "data.sock").exists()
    assert terminate(proc, sig) == 0
    assert not (run_dir / "control.sock").exists() and not (run_dir / "data.sock").exists()


@requires_capture
def test_agent_process_end_to_end_on_loopback(start_agent, run_dir: Path) -> None:
    proc = start_agent("--allow", "lo", "--allow-uid", str(os.geteuid()))
    port = free_udp_port()
    with IpcFrameSource(run_dir, iface_resolver=None) as source:
        source.start("lo", snaplen=96, bpf_filter=f"udp port {port}")
        send_udp(300, port)
        frames = collect_frames(source, 2)
        status = source.stop()
    assert len(frames) == 2 and all(f.iface == "lo" and f.wire_len == 14 + 20 + 8 + 300 for f in frames)
    assert (status.state, status.frames_sent) == ("idle", 2)
    assert terminate(proc) == 0


@requires_capture
def test_killing_the_core_stops_the_capture_in_the_agent_process(start_agent, run_dir: Path) -> None:
    """core が(接続を切ったまま)消えたら、agent は通信を取り続けない。"""
    start_agent("--allow", "lo", "--allow-uid", str(os.geteuid()))
    source = IpcFrameSource(run_dir, iface_resolver=None)
    source.connect()
    source.start("lo")
    assert source.control.status().state == "capturing"
    source.close()  # core の終了(ソケットが閉じる)

    with IpcFrameSource(run_dir, iface_resolver=None) as other:
        assert wait_for(lambda: other.control.status().state == "idle", timeout=10)
        assert other.control.status().stop_reason == "control_disconnected"


# ============ 3. 権限分離の実証 ============

CORE_SCRIPT = r"""
import json, os, socket, sys, time
sys.path.insert(0, sys.argv[1])
from netsentinel.ipc.client import IpcFrameSource
run_dir, port = sys.argv[2], int(sys.argv[3])

try:
    socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)  # core 自身はキャプチャできないこと
    direct = "allowed"
except PermissionError:
    direct = "denied"

with IpcFrameSource(run_dir, iface_resolver=None) as source:
    source.start("lo", snaplen=64, bpf_filter=f"udp port {port}")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
        tx.sendto(b"B" * 200, ("127.0.0.1", port))
    frames, deadline = [], time.monotonic() + 5
    while len(frames) < 2 and time.monotonic() < deadline:
        batch = source.recv_batch(timeout=0.1)
        if batch is not None:
            frames.extend(batch.frames)
    source.stop()
print(json.dumps({"uid": os.geteuid(), "direct_capture": direct,
                  "wire_lens": [f.wire_len for f in frames], "ifaces": [f.iface for f in frames]}))
"""


@requires_capture
@pytest.mark.skipif(os.geteuid() != 0 or shutil.which("setpriv") is None, reason="root と setpriv が必要")
def test_unprivileged_core_receives_frames_from_privileged_agent(start_agent, run_dir: Path) -> None:
    """設計の核心: キャプチャ権限を持つのは agent だけ。非特権の core は、IPC 経由でだけフレームを受け取る。"""
    nobody = 65534
    os.chmod(run_dir, 0o711)  # nobody がソケットのディレクトリまで辿れるように(run_dir 自体は root 所有の一時領域)
    sockets = run_dir / "sock"
    start_agent("--allow", "lo", "--allow-uid", str(nobody), "--socket-uid", str(nobody),
                "--socket-gid", str(nobody), directory=sockets)
    port = free_udp_port()
    result = subprocess.run(
        ["setpriv", f"--reuid={nobody}", f"--regid={nobody}", "--clear-groups",
         sys.executable, "-c", CORE_SCRIPT, str(SRC_DIR), str(sockets), str(port)],
        capture_output=True, text=True, timeout=60, env={"PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1"})
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["uid"] == nobody
    assert report["direct_capture"] == "denied"  # core は自分ではキャプチャできない
    assert report["wire_lens"] == [14 + 20 + 8 + 200] * 2  # それでも agent 経由でフレームが届く
    assert report["ifaces"] == ["lo", "lo"]


# ============ 4. 権限のない環境 ============


@pytest.mark.skipif(can_capture_on_lo(), reason="権限のある環境では、permission_denied は起きない")
def test_missing_capability_is_reported_to_core_as_permission_denied(start_agent, run_dir: Path) -> None:
    start_agent("--allow", "lo", "--allow-uid", str(os.geteuid()))
    with IpcFrameSource(run_dir, iface_resolver=None) as source:
        with pytest.raises(AgentError) as exc:
            source.start("lo")
        assert exc.value.code == ErrorCode.PERMISSION_DENIED
        assert "CAP_NET_RAW" in exc.value.message
        assert source.control.status().state == "idle"


# ============ 5. 実カーネル → agent → IPC → pcaptool record → pcap ファイル(Step 5) ============


def run_pcaptool(args: list[str], *, as_nobody: bool = False, timeout: float = 60) -> subprocess.CompletedProcess:
    cmd = [sys.executable, "-m", "netsentinel.cli.pcaptool", *args]
    if as_nobody:
        cmd = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", *cmd]
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(SRC_DIR), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)


def send_when_recording(port: int, count: int = 3) -> threading.Thread:
    """record が始まるのを少し待ってから UDP を送る(別スレッド)。"""
    def run() -> None:
        time.sleep(1.0)
        for _ in range(count):
            send_udp(250, port)
            time.sleep(0.05)
    thread = threading.Thread(target=run)
    thread.start()
    return thread


@requires_capture
def test_pcaptool_record_saves_real_loopback_traffic_to_a_pcap(start_agent, run_dir: Path, tmp_path: Path) -> None:
    from netsentinel.pcap import PcapReader

    start_agent("--allow", "lo", "--allow-uid", str(os.geteuid()))
    port = free_udp_port()
    out = tmp_path / "lo.pcapng"
    sender = send_when_recording(port)
    result = run_pcaptool(["record", "--run-dir", str(run_dir), "-i", "lo", "-o", str(out), "--format", "pcapng",
                           "--snaplen", "96", "-f", f"udp port {port}", "--duration", "3"])
    sender.join()
    assert result.returncode == 0, result.stderr
    with PcapReader(out) as reader:
        frames = list(reader)
    assert len(frames) == 6  # 3 パケット × (OUT と IN)
    assert {f.direction for f in frames} == {Direction.IN, Direction.OUT}
    assert all(f.iface == "lo" and f.cap_len == 96 and f.wire_len == 14 + 20 + 8 + 250 for f in frames)
    assert "取りこぼし: カーネル 0 / agent 0 / core キュー 0" in result.stdout


@requires_capture
@pytest.mark.skipif(os.geteuid() != 0 or shutil.which("setpriv") is None, reason="root と setpriv が必要")
def test_unprivileged_core_records_a_pcap_through_the_privileged_agent(start_agent, run_dir: Path) -> None:
    """権限分離の総仕上げ: nobody の core が、自分では何も特権を持たずに、agent 経由で pcap を保存できる。"""
    from netsentinel.pcap import PcapReader

    nobody = 65534
    os.chmod(run_dir, 0o711)
    sockets, out_dir = run_dir / "sock", run_dir / "out"
    out_dir.mkdir()
    os.chown(out_dir, nobody, nobody)
    start_agent("--allow", "lo", "--allow-uid", str(nobody), "--socket-uid", str(nobody),
                "--socket-gid", str(nobody), directory=sockets)
    port = free_udp_port()
    sender = send_when_recording(port, count=2)
    result = run_pcaptool(["record", "--run-dir", str(sockets), "-i", "lo", "-o", str(out_dir / "cap.pcap"),
                           "-f", f"udp port {port}", "--duration", "3", "--agent-uid", "0",
                           "--agent-uid", str(os.geteuid())], as_nobody=True)
    sender.join()
    assert result.returncode == 0, result.stderr
    saved = out_dir / "cap.pcap"
    assert saved.stat().st_uid == nobody and oct(saved.stat().st_mode & 0o777) == "0o600"
    with PcapReader(saved) as reader:
        assert len(list(reader)) == 4


@requires_capture
def test_pcaptool_reports_invalid_filter_from_the_real_agent(start_agent, run_dir: Path, tmp_path: Path) -> None:
    start_agent("--allow", "lo", "--allow-uid", str(os.geteuid()))
    result = run_pcaptool(["record", "--run-dir", str(run_dir), "-i", "lo", "-o", str(tmp_path / "x.pcap"),
                           "-f", "tcp port abc"])
    assert result.returncode == 1 and "invalid_filter" in result.stderr and not (tmp_path / "x.pcap").exists()
