"""agent ⇄ core の IPC 全体のテスト。偽エンジンを注入するので、特権もネットワークも不要。

agent(サーバ)はテストプロセス内のスレッドで動き、実際の AF_UNIX ソケットで core 側
(IpcFrameSource)とやり取りする。重点は「取りこぼしの会計が合うこと」と「安全側に倒れること」。
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from conftest import Collector, wait_for
from fake_engine import FakeEngine, frame_index, make_frames

from netsentinel.core.errors import AgentError, CaptureError, CapturePermissionError, FilterError, IpcError
from netsentinel.core.interfaces import FrameSource
from netsentinel.ipc import control as ctl
from netsentinel.ipc.client import AgentClient, IpcFrameSource
from netsentinel.ipc.control import ErrorCode
from netsentinel.ipc.server import AgentConfig, AgentServer
from netsentinel.ipc.sockets import connect_seqpacket


def drain_until_final(source: IpcFrameSource, status, *, timeout: float = 10.0) -> list:
    """stop() 後、最終バッチ(batch_seq == 送信したバッチ総数 - 1)まで読み切る。"""
    batches = []
    last_seq = status.batches_sent + status.batches_dropped - 1
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        batch = source.recv_batch(timeout=0.1)
        if batch is None:
            continue
        batches.append(batch)
        if batch.batch_seq == last_seq:
            return batches
    raise AssertionError(f"最終バッチ(seq={last_seq})に到達できませんでした。受信 {len(batches)} 個")


# ============ 基本動作 ============


def test_ping_and_protocol_conformance(make_env) -> None:
    env = make_env()
    env.source.control.ping()
    assert isinstance(env.source, FrameSource)


def test_list_interfaces_reports_allowed_flag(make_env) -> None:
    env = make_env()
    interfaces = {i.info.name: i for i in env.source.control.list_interfaces()}
    assert interfaces["fake0"].allowed is True
    assert interfaces["other0"].allowed is False
    assert interfaces["fake0"].info.capturable


def test_frames_arrive_intact_in_order_with_resolved_iface(make_env) -> None:
    sent = make_frames(500, size=100, ifindex=3)
    env = make_env(engines=[FakeEngine(sent)])
    source = env.source
    source.start("fake0", snaplen=128, bpf_filter="tcp")
    assert env.requests == [("fake0", 128, "tcp")]  # 引数が、そのままエンジンの生成に渡る
    assert wait_for(lambda: env.engines[0].exhausted.is_set())

    status = source.stop()
    batches = drain_until_final(source, status)

    received = [f for b in batches for f in b.frames]
    assert len(received) == 500
    assert [frame_index(f) for f in received] == list(range(500))  # 順序が保たれる
    for got, want in zip(received, sent):
        assert (got.ts_ns, got.data, got.wire_len, got.cap_len, got.ifindex, got.link_type, got.direction) == (
            want.ts_ns, want.data, want.wire_len, want.cap_len, want.ifindex, want.link_type, want.direction)
        assert got.iface == "ifx3"  # ifindex から core 側で解決される
    assert [b.batch_seq for b in batches] == list(range(len(batches)))  # 連番に欠けがない
    stats = source.stats()
    assert (stats.frames, stats.lost_batches, stats.kernel_drops, stats.agent_drops) == (500, 0, 0, 0)
    assert (status.state, status.frames_captured, status.frames_sent) == ("idle", 500, 500)
    assert status.stop_reason == "requested"
    assert env.engines[0].closed


def test_batches_respect_the_frame_limit(make_env) -> None:
    env = make_env(engines=[FakeEngine(make_frames(400))], batch_max_frames=50)
    env.source.start("fake0")
    wait_for(lambda: env.engines[0].exhausted.is_set())
    batches = drain_until_final(env.source, env.source.stop())
    assert all(len(b.frames) <= 50 for b in batches)
    assert sum(len(b.frames) for b in batches) == 400
    assert sum(1 for b in batches if b.frames) >= 8


def test_batches_respect_the_byte_limit(make_env) -> None:
    env = make_env(engines=[FakeEngine(make_frames(300, size=1000))], batch_max_bytes=4096)
    env.source.start("fake0")
    wait_for(lambda: env.engines[0].exhausted.is_set())
    batches = drain_until_final(env.source, env.source.stop())
    # しきい値に達したら閉じる: 1バッチは「しきい値 + 最後の1フレーム」を超えない
    assert all(36 + sum(24 + len(f.data) for f in b.frames) <= 4096 + 24 + 1000 for b in batches)


def test_status_while_capturing(make_env) -> None:
    env = make_env(engines=[FakeEngine(make_frames(10))])
    env.source.start("fake0", snaplen=200, bpf_filter="udp")
    assert wait_for(lambda: env.source.control.status().frames_captured == 10)
    status = env.source.control.status()
    assert (status.state, status.iface, status.snaplen, status.bpf_filter) == ("capturing", "fake0", 200, "udp")
    assert status.data_connected is True


# ============ 取りこぼしの会計 ============


def test_kernel_drops_are_propagated_to_core(make_env) -> None:
    env = make_env(engines=[FakeEngine(make_frames(20), kernel_drops=7)])
    env.source.start("fake0")
    wait_for(lambda: env.engines[0].exhausted.is_set())
    status = env.source.stop()
    drain_until_final(env.source, status)
    assert status.kernel_drops == 7
    assert env.source.stats().kernel_drops == 7  # 最終バッチのヘッダで、core に届いている


def test_idle_period_still_reports_new_drops(make_env) -> None:
    """通信が途切れていても(フレームが来なくても)、取りこぼしの増加は core に伝わる(ハートビート)。"""
    engine = FakeEngine()
    env = make_env(engines=[engine])
    env.source.start("fake0")
    engine.kernel_drops = 5
    deadline = time.monotonic() + 5
    seen = 0
    while time.monotonic() < deadline and seen != 5:
        batch = env.source.recv_batch(timeout=0.1)
        seen = batch.kernel_drops if batch is not None else seen
    assert seen == 5


def test_accounting_is_conserved_under_backpressure(make_env) -> None:
    """core が読まないままバッファが詰まっても、frames_captured = frames_sent + agent_drops が成り立つ。

    これが取りこぼし監視の土台。「落としたのに数えていない」を許さない。
    """
    total = 20_000
    env = make_env(engines=[FakeEngine(make_frames(total, size=1000))], queue_frames=100_000)
    source = env.source
    source.start("fake0", snaplen=1000)  # core はまだ読まない
    assert wait_for(lambda: env.engines[0].exhausted.is_set(), timeout=20)
    # sender がキューを捌き切り、詰まったバッチを捨て終えるまで待つ
    assert wait_for(lambda: (s := source.control.status()).queue_depth == 0 and s.batches_dropped > 0, timeout=20)

    # 読み手を先に起動してから stop する(最終バッチは、data が詰まっていれば待って送られるため)
    collector = Collector(source).start()
    status = source.stop()
    assert wait_for(lambda: collector.batches and collector.batches[-1].batch_seq
                    >= status.batches_sent + status.batches_dropped - 1, timeout=20)
    batches = collector.stop()
    assert collector.error is None

    assert status.agent_drops > 0, "バックプレッシャが起きていない(テストが空洞化)"
    assert status.frames_captured == total
    assert status.frames_captured == status.frames_sent + status.agent_drops  # 保存則
    received = [f for b in batches for f in b.frames]
    assert len(received) == status.frames_sent  # 送れたと数えた分が、すべて core に届いている
    indexes = [frame_index(f) for f in received]
    assert indexes == sorted(set(indexes))  # 重複なし・順序保持(欠けているのは捨てた分だけ)
    assert all(f.data[4:] == bytes([frame_index(f) % 251]) * 996 for f in received)  # 中身の破損なし
    stats = source.stats()
    assert stats.agent_drops == status.agent_drops  # 最終バッチのヘッダで、core も同じ数を知っている
    assert stats.lost_batches == status.batches_dropped  # 捨てたバッチは、連番の飛びとして検知できる


def test_queue_overflow_is_counted(make_env) -> None:
    """capture が速すぎて sender が追いつかないとき、capture は待たずに捨てて数える。"""
    total = 3000
    env = make_env(engines=[FakeEngine(make_frames(total))], queue_frames=4, batch_max_delay_s=0.05)
    collector = Collector(env.source).start()
    env.source.start("fake0")
    assert wait_for(lambda: env.engines[0].exhausted.is_set(), timeout=20)
    status = env.source.stop()
    wait_for(lambda: collector.batches and collector.batches[-1].batch_seq
             >= status.batches_sent + status.batches_dropped - 1, timeout=20)
    collector.stop()
    assert status.agent_drops > 0, "キューが溢れていない(テストが空洞化)"
    assert status.frames_captured == total == status.frames_sent + status.agent_drops
    assert len(collector.frames) == status.frames_sent
    assert env.source.stats().agent_drops == status.agent_drops


def test_large_frames_fit_the_socket_limits(make_env) -> None:
    """snaplen の上限級(60000B)のフレームでも、バッチが送信バッファに収まって届く。"""
    env = make_env(engines=[FakeEngine(make_frames(300, size=60000))], max_snaplen=65535)
    collector = Collector(env.source).start()
    env.source.start("fake0", snaplen=60000)
    assert wait_for(lambda: env.engines[0].exhausted.is_set(), timeout=20)
    status = env.source.stop()
    wait_for(lambda: collector.batches and collector.batches[-1].batch_seq
             >= status.batches_sent + status.batches_dropped - 1, timeout=20)
    collector.stop()
    assert collector.error is None
    assert status.frames_captured == status.frames_sent + status.agent_drops
    assert len(collector.frames) == status.frames_sent > 0
    assert all(f.cap_len == 60000 == len(f.data) for f in collector.frames)


# ============ start の検証(core は信用しない) ============


def _code(exc: pytest.ExceptionInfo[AgentError]) -> str:
    return exc.value.code


def test_start_rejects_interface_outside_allowlist(make_env) -> None:
    env = make_env()
    with pytest.raises(AgentError) as exc:
        env.source.start("other0")
    assert _code(exc) == ErrorCode.NOT_ALLOWED
    assert env.requests == []  # エンジンは作られてもいない


def test_start_rejects_snaplen_above_agent_limit(make_env) -> None:
    env = make_env(max_snaplen=512)
    with pytest.raises(AgentError) as exc:
        env.source.start("fake0", snaplen=513)
    assert _code(exc) == ErrorCode.NOT_ALLOWED
    env.source.start("fake0", snaplen=512)  # 上限ちょうどは許可


@pytest.mark.parametrize(
    "args",
    [
        {"iface": 5}, {"iface": ""}, {"iface": "fake0", "snaplen": "256"}, {"iface": "fake0", "snaplen": True},
        {"iface": "fake0", "snaplen": 0}, {"iface": "fake0", "snaplen": -5},
        {"iface": "fake0", "bpf_filter": 5}, {"iface": "fake0", "extra": 1}, {},
    ],
)
def test_start_rejects_malformed_arguments(make_env, args: dict) -> None:
    env = make_env()
    with pytest.raises(AgentError) as exc:
        env.source.control.request("start", **args)
    assert _code(exc) == ErrorCode.BAD_REQUEST
    assert env.requests == []


@pytest.mark.parametrize(
    ("raised", "code"),
    [
        (FilterError("構文エラー"), ErrorCode.INVALID_FILTER),
        (CapturePermissionError("権限なし"), ErrorCode.PERMISSION_DENIED),
        (CaptureError("IF が DOWN"), ErrorCode.CAPTURE_ERROR),
        (ValueError("snaplen が範囲外"), ErrorCode.BAD_REQUEST),
    ],
)
def test_engine_creation_errors_are_mapped_to_codes(make_env, raised: Exception, code: str) -> None:
    def failing(_i: str, _s: int, _f: str | None):
        raise raised

    env = make_env(failing)
    with pytest.raises(AgentError) as exc:
        env.source.start("fake0")
    assert _code(exc) == code
    assert env.source.control.status().state == "idle"  # 失敗した start が、セッションを残さない


def test_engine_open_failure_is_mapped_too(make_env) -> None:
    class Broken(FakeEngine):
        def open(self) -> None:
            raise CapturePermissionError("CAP_NET_RAW がありません")

    env = make_env(engines=[Broken()])
    with pytest.raises(AgentError) as exc:
        env.source.start("fake0")
    assert _code(exc) == ErrorCode.PERMISSION_DENIED


def test_start_twice_is_rejected_and_first_session_survives(make_env) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)])
    env.source.start("fake0")
    with pytest.raises(AgentError) as exc:
        env.source.start("fake0")
    assert _code(exc) == ErrorCode.ALREADY_RUNNING
    assert wait_for(lambda: env.source.control.status().frames_captured > 0)  # 最初のセッションは無事


def test_start_requires_a_data_connection(make_env) -> None:
    env = make_env(connect=False)
    with AgentClient(env.config.control_path, timeout=3.0) as client:  # data には繋がない
        with pytest.raises(AgentError) as exc:
            client.start("fake0")
        assert _code(exc) == ErrorCode.NO_DATA_CLIENT
        assert client.status().state == "idle"


def test_unknown_command_and_extra_args_on_simple_commands(make_env) -> None:
    env = make_env()
    with pytest.raises(AgentError) as exc:
        env.source.control.request("nope")
    assert _code(exc) == ErrorCode.UNKNOWN_COMMAND
    with pytest.raises(AgentError) as exc:
        env.source.control.request("stop", force=True)
    assert _code(exc) == ErrorCode.BAD_REQUEST


# ============ stop / 再開始 ============


def test_stop_is_idempotent(make_env) -> None:
    env = make_env(engines=[FakeEngine(make_frames(5))])
    first = env.source.control.stop()
    assert first.state == "idle" and first.frames_captured == 0  # 動いていなくても成功
    env.source.start("fake0")
    assert wait_for(lambda: env.source.control.status().frames_captured == 5)
    stopped = env.source.stop()
    again = env.source.stop()
    assert stopped.state == again.state == "idle"
    assert again.frames_captured == 5 and again.stop_reason == "requested"  # 直近の最終状態が見える


def test_restart_resets_counters_and_discards_stale_batches(make_env) -> None:
    env = make_env(engines=[FakeEngine(make_frames(100)), FakeEngine(make_frames(50, start=1000))])
    source = env.source
    source.start("fake0")
    wait_for(lambda: env.engines[0].exhausted.is_set())
    source.stop()  # 1回目のバッチは読まないまま放置する(古いバッチが data に残る)

    source.start("fake0")  # 古いバッチを読み捨て、数え直す
    wait_for(lambda: env.engines[1].exhausted.is_set())
    batches = drain_until_final(source, source.stop())
    frames = [f for b in batches for f in b.frames]
    assert [frame_index(f) for f in frames] == list(range(1000, 1050))  # 2回目の分だけ
    assert batches[0].batch_seq == 0  # 連番は start のたびに 0 から
    assert source.stats().frames == 50 and source.stats().lost_batches == 0


# ============ 安全側に倒れる挙動 ============


def test_control_disconnect_stops_capture(make_env) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)])
    env.source.start("fake0")
    assert wait_for(lambda: env.source.control.status().frames_captured > 0)
    env.source.control.close()  # core が落ちた/切れた

    with AgentClient(env.config.control_path, timeout=3.0) as other:
        assert wait_for(lambda: other.status().state == "idle")
        status = other.status()
    assert status.stop_reason == "control_disconnected"
    assert env.engines[0].closed  # エンジン(特権のソケット)も閉じられている


def test_data_disconnect_stops_capture(make_env) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)])
    env.source.start("fake0")
    assert wait_for(lambda: env.source.control.status().frames_captured > 0)
    env.source._data.close()  # data だけ切る(core の受信側が落ちた)
    env.source._data = None

    assert wait_for(lambda: env.source.control.status().state == "idle", timeout=10)
    status = env.source.control.status()
    assert status.stop_reason == "data_peer_closed"
    assert status.data_connected is False
    assert env.engines[0].closed


def test_capture_error_stops_the_session_and_is_reported(make_env) -> None:
    env = make_env(engines=[FakeEngine(make_frames(10), fail_after=10)])
    env.source.start("fake0")
    assert wait_for(lambda: env.source.control.status().state == "idle", timeout=10)
    status = env.source.control.status()
    assert status.stop_reason is not None and status.stop_reason.startswith("capture_error")
    assert env.engines[0].closed
    # 自動停止の後でも、通常どおり再開始できる
    env.engines.append(FakeEngine(make_frames(3, start=500)))
    env.source.start("fake0")


def test_data_reconnect_allows_a_new_session(make_env, run_dir: Path) -> None:
    env = make_env(engines=[FakeEngine(infinite=True), FakeEngine(make_frames(20, start=700))])
    env.source.start("fake0")
    assert wait_for(lambda: env.source.control.status().frames_captured > 0)
    env.source.close()  # control も data も切る
    wait_for(lambda: env.server._session is None, timeout=10)

    fresh = IpcFrameSource(run_dir, timeout=3.0, iface_resolver=lambda i: f"ifx{i}")
    fresh.connect()
    try:
        fresh.start("fake0")
        wait_for(lambda: env.engines[1].exhausted.is_set())
        frames = [f for b in drain_until_final(fresh, fresh.stop()) for f in b.frames]
        assert [frame_index(f) for f in frames] == list(range(700, 720))
    finally:
        fresh.close()


# ============ 接続元の認証 ============


def test_connection_from_unlisted_uid_is_rejected(make_env) -> None:
    env = make_env(allowed_uids=frozenset({os.geteuid() + 1}))
    with pytest.raises(IpcError):
        env.source.control.ping()  # 接続は成立するが、agent が uid を見て即座に切る
    assert env.server._session is None


def test_client_refuses_an_agent_running_as_unexpected_uid(make_env, run_dir: Path) -> None:
    env = make_env(connect=False)
    wrong = frozenset({os.geteuid() + 1})
    source = IpcFrameSource(run_dir, timeout=3.0, agent_uids=wrong)
    with pytest.raises(IpcError, match="想定外のユーザー"):
        source.connect()
    # 接続の途中で失敗しても、中途半端に開いたままにならない
    with pytest.raises(IpcError):
        source.recv_batch(timeout=0)
    assert env.server._session is None


# ============ 不正な入力に対する堅牢性 ============


def test_server_survives_garbage_on_control(make_env) -> None:
    env = make_env(connect=False)
    raw = connect_seqpacket(env.config.control_path, timeout=3.0)
    try:
        for payload in (b"garbage", b"\xff\xfe\x00", b"{}", b"[" * 5000, b" " * (ctl.MAX_MESSAGE_BYTES + 100), b"null"):
            raw.send(payload)
            reply = ctl.decode_response(raw.recv(ctl.MAX_MESSAGE_BYTES + 1))
            assert reply.ok is False and reply.error_code in (ErrorCode.BAD_REQUEST, ErrorCode.UNKNOWN_COMMAND)
        raw.send(ctl.encode_request(9, "ping"))  # 壊れた入力のあとでも、通常の要求は処理される
        assert ctl.decode_response(raw.recv(4096)).ok is True
    finally:
        raw.close()


def test_garbage_on_data_channel_does_not_disturb_agent(make_env) -> None:
    env = make_env(engines=[FakeEngine(make_frames(30))])
    env.source._data.send(b"x" * 10_000)  # core は data で何も送らない決まり。送られても無視される
    env.source.start("fake0")
    wait_for(lambda: env.engines[0].exhausted.is_set())
    frames = [f for b in drain_until_final(env.source, env.source.stop()) for f in b.frames]
    assert len(frames) == 30


# ============ サーバのライフサイクル ============


def test_close_removes_socket_files_and_stops_capture(make_env) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)])
    env.source.start("fake0")
    wait_for(lambda: env.source.control.status().frames_captured > 0)
    env.server.close()
    assert not env.config.control_path.exists() and not env.config.data_path.exists()
    assert env.engines[0].closed


def test_second_agent_on_same_run_dir_is_refused(make_env) -> None:
    env = make_env(connect=False)
    second = AgentServer(env.config, engine_factory=lambda *_: FakeEngine(), interface_lister=lambda: [])
    with pytest.raises(IpcError, match="すでに動いています"):
        second.start()
    assert env.config.control_path.exists()  # 先に動いていた agent のソケットは無傷
    AgentClient(env.config.control_path).connect()


def test_sockets_are_owner_group_only(make_env) -> None:
    env = make_env(connect=False)
    for path in (env.config.control_path, env.config.data_path):
        assert (path.stat().st_mode & 0o777) == 0o660


def test_start_twice_on_the_server_object_is_an_error(make_env) -> None:
    env = make_env(connect=False)
    with pytest.raises(IpcError):
        env.server.start()


def test_config_object_is_what_the_server_uses(make_env) -> None:
    env = make_env(connect=False, max_snaplen=1234)
    assert env.server.config.max_snaplen == 1234 and isinstance(env.server.config, AgentConfig)
