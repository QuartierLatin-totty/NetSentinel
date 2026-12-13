"""AfPacketEngine のテスト。

前半: 特権不要の純粋なロジック。
後半: lo で実際にキャプチャする統合テスト(CAP_NET_RAW がなければ自動で skip)。
"""

from __future__ import annotations

import socket
import struct
import time
from collections.abc import Iterator

import pytest

from netsentinel.capture.engines import AfPacketEngine
from netsentinel.capture.engines import afpacket_engine as ae
from netsentinel.capture.engines.afpacket_engine import (
    direction_from_pkttype,
    wire_len_from_ancillary,
)
from netsentinel.core.errors import CaptureError
from netsentinel.core.interfaces import CaptureEngine
from netsentinel.core.models import Direction, InterfaceInfo, LinkType, OperState, RawFrame

from capture_env import requires_capture  # tests/unit/ 内の共通ヘルパー


def aux(tp_len: int) -> tuple[int, int, bytes]:
    """PACKET_AUXDATA の補助データ(cmsg)を作る。"""
    payload = ae._AUXDATA.pack(0, tp_len, tp_len, 0, 14, 0, 0)
    return (ae.SOL_PACKET, ae.PACKET_AUXDATA, payload)


def fake_info(*, admin_up: bool = True, link_type: LinkType | None = LinkType.ETHERNET) -> InterfaceInfo:
    return InterfaceInfo(
        name="fake0", index=99, admin_up=admin_up, operstate=OperState.UP, mtu=1500,
        mac=None, is_loopback=False, is_virtual=False, link_type=link_type,
    )


# --- 特権不要のテスト ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("pkttype", "expected"),
    [
        (socket.PACKET_HOST, Direction.IN),
        (socket.PACKET_OUTGOING, Direction.OUT),
        (socket.PACKET_BROADCAST, Direction.OTHER),
        (socket.PACKET_MULTICAST, Direction.OTHER),
        (socket.PACKET_OTHERHOST, Direction.OTHER),
        (socket.PACKET_LOOPBACK, Direction.OTHER),
        (99, Direction.OTHER),
    ],
)
def test_direction_from_pkttype(pkttype: int, expected: Direction) -> None:
    assert direction_from_pkttype(pkttype) is expected


def test_wire_len_comes_from_auxdata() -> None:
    assert wire_len_from_ancillary([aux(442)], fallback=64) == 442


def test_wire_len_falls_back_when_no_auxdata() -> None:
    assert wire_len_from_ancillary([], fallback=64) == 64


def test_wire_len_ignores_other_cmsg_and_short_payload() -> None:
    other_level = (socket.SOL_SOCKET, ae.PACKET_AUXDATA, aux(900)[2])
    other_type = (ae.SOL_PACKET, 99, aux(900)[2])
    short = (ae.SOL_PACKET, ae.PACKET_AUXDATA, b"\x00" * 8)
    assert wire_len_from_ancillary([other_level, other_type, short], fallback=64) == 64


def test_wire_len_is_never_smaller_than_captured_bytes() -> None:
    assert wire_len_from_ancillary([aux(10)], fallback=64) == 64


def test_kernel_struct_sizes() -> None:
    assert ae._AUXDATA.size == 20
    assert ae._STATS.size == 8


@pytest.mark.parametrize("snaplen", [0, 13, 65536, -1])
def test_invalid_snaplen_rejected(snaplen: int) -> None:
    with pytest.raises(ValueError):
        AfPacketEngine("lo", snaplen=snaplen)


@pytest.mark.parametrize("rcvbuf", [0, -5])
def test_invalid_rcvbuf_rejected(rcvbuf: int) -> None:
    with pytest.raises(ValueError):
        AfPacketEngine("lo", rcvbuf=rcvbuf)


def test_open_unknown_interface_raises_capture_error() -> None:
    engine = AfPacketEngine("nope0", lookup=lambda _name: None)
    with pytest.raises(CaptureError, match="見つかりません"):
        engine.open()


@pytest.mark.parametrize(
    "info", [fake_info(admin_up=False), fake_info(link_type=None)], ids=["admin-down", "unsupported-type"]
)
def test_open_refuses_non_capturable_interface(info: InterfaceInfo) -> None:
    engine = AfPacketEngine("fake0", lookup=lambda _name: info)
    with pytest.raises(CaptureError, match="対象にできません"):
        engine.open()


def test_recv_before_open_raises() -> None:
    with pytest.raises(CaptureError, match="open されていません"):
        AfPacketEngine("lo").recv(0)


def test_close_is_idempotent_and_stats_available_when_closed() -> None:
    engine = AfPacketEngine("lo")
    engine.close()
    engine.close()
    assert engine.stats().frames_delivered == 0
    assert engine.rcvbuf_bytes is None


def test_engine_satisfies_capture_engine_protocol() -> None:
    assert isinstance(AfPacketEngine("lo"), CaptureEngine)


# --- lo での統合テスト(CAP_NET_RAW が必要) ------------------------------------------


@pytest.fixture
def engine() -> Iterator[AfPacketEngine]:
    with AfPacketEngine("lo", snaplen=64) as e:
        yield e


def _udp_dst_port(data: bytes) -> int | None:
    """IPv4(オプションなし)の UDP の宛先ポート。テスト用に「自分の送ったフレーム」を見分ける。"""
    if len(data) < 38 or data[12:14] != b"\x08\x00" or data[14] != 0x45 or data[23] != 17:
        return None
    return struct.unpack("!H", data[36:38])[0]


def _send_udp_and_collect(engine: AfPacketEngine, payload_len: int) -> list[RawFrame]:
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        rx.bind(("127.0.0.1", 0))
        port = rx.getsockname()[1]
        tx.sendto(b"A" * payload_len, ("127.0.0.1", port))
        found: list[RawFrame] = []
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and len(found) < 2:
            frame = engine.recv(timeout=0.2)
            if frame is not None and _udp_dst_port(frame.data) == port:
                found.append(frame)
        return found
    finally:
        rx.close()
        tx.close()


@requires_capture
def test_captures_udp_on_loopback_with_exact_wire_len(engine: AfPacketEngine) -> None:
    frames = _send_udp_and_collect(engine, payload_len=400)

    # lo では1パケットが「送信(OUT)」と「受信(IN)」の2回見える
    assert [f.direction for f in frames] == [Direction.OUT, Direction.IN]
    for f in frames:
        assert f.wire_len == 14 + 20 + 8 + 400  # Ethernet + IPv4 + UDP + payload: 元の長さ
        assert f.cap_len == len(f.data) == 64  # snaplen で切り詰められている
        assert f.link_type is LinkType.ETHERNET
        assert f.iface == "lo"
        assert f.ifindex == socket.if_nametoindex("lo")
        assert abs(f.ts_ns - time.time_ns()) < 5_000_000_000  # 現在時刻付近(ナノ秒)


@requires_capture
def test_small_frame_is_not_truncated() -> None:
    with AfPacketEngine("lo", snaplen=1500) as engine:
        frames = _send_udp_and_collect(engine, payload_len=10)
    assert len(frames) == 2
    assert all(f.wire_len == f.cap_len == 14 + 20 + 8 + 10 for f in frames)


@requires_capture
def test_recv_returns_none_on_timeout(engine: AfPacketEngine) -> None:
    for _ in range(200):  # 他のプロセスの lo 通信を読み切るまで待つ
        if engine.recv(timeout=0.05) is None:
            return
    pytest.fail("timeout しても None が返らない(lo の通信が止まらない)")


@requires_capture
def test_recv_timeout_zero_does_not_block(engine: AfPacketEngine) -> None:
    start = time.monotonic()
    for _ in range(50):
        engine.recv(timeout=0)
    assert time.monotonic() - start < 2


@requires_capture
def test_stats_accumulate_and_survive_kernel_reset(engine: AfPacketEngine) -> None:
    _send_udp_and_collect(engine, payload_len=100)
    first = engine.stats()
    second = engine.stats()  # カーネル側のカウンタは1回目の読み出しで 0 に戻っている
    assert first.frames_delivered >= 2
    assert first.kernel_seen >= first.frames_delivered
    assert second.kernel_seen >= first.kernel_seen  # 累積値が減らない
    assert second.kernel_drops == first.kernel_drops == 0


@requires_capture
def test_stats_available_after_close() -> None:
    with AfPacketEngine("lo") as engine:
        _send_udp_and_collect(engine, payload_len=50)
    assert engine.stats().frames_delivered >= 2


@requires_capture
def test_reopen_resets_counters() -> None:
    engine = AfPacketEngine("lo")
    with engine:
        _send_udp_and_collect(engine, payload_len=50)
    engine.open()
    try:
        assert engine.stats().frames_delivered == 0
    finally:
        engine.close()


@requires_capture
def test_double_open_raises() -> None:
    with AfPacketEngine("lo") as engine, pytest.raises(CaptureError, match="すでに"):
        engine.open()


@requires_capture
def test_socket_is_released_on_close() -> None:
    engine = AfPacketEngine("lo")
    engine.open()
    sock = engine._sock
    assert sock is not None
    engine.close()
    assert sock.fileno() == -1
    with pytest.raises(CaptureError):
        engine.recv(0)
