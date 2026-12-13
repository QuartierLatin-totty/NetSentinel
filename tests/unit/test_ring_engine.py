"""RingEngine(TPACKET_V3 mmap リング)と AutoEngine のテスト。

前半: 特権不要の純粋なロジック。後半: lo での実機テスト(CAP_NET_RAW が無ければ skip)。
実機テストの oracle は「AfPacketEngine と同じ観測になること」と「保存則:
受け取った数 + カーネルが数えた drops == カーネルが見た数」。
"""

from __future__ import annotations

import socket
import struct
import time
from collections.abc import Iterator

import pytest

from netsentinel.capture.engines import AfPacketEngine, AutoEngine, RingEngine
from netsentinel.capture.engines import ring_engine as re_
from netsentinel.core.errors import CaptureError, CapturePermissionError
from netsentinel.core.interfaces import CaptureEngine
from netsentinel.core.models import CaptureStats, Direction, InterfaceInfo, LinkType, OperState, RawFrame

from capture_env import requires_capture


def fake_info(*, admin_up: bool = True, link_type: LinkType | None = LinkType.ETHERNET) -> InterfaceInfo:
    return InterfaceInfo(
        name="fake0", index=99, admin_up=admin_up, operstate=OperState.UP, mtu=1500,
        mac=None, is_loopback=False, is_virtual=False, link_type=link_type,
    )


# --- 特権不要 -----------------------------------------------------------------------


def test_struct_layouts_match_kernel_abi() -> None:
    assert re_._REQ3.size == 28  # struct tpacket_req3
    assert re_._PKT.size == 48 + 11  # tpacket3_hdr(48) + sockaddr_ll の sll_pkttype まで
    assert re_._U32.size == 4


@pytest.mark.parametrize("ring_bytes", [1, 4096, 100_000, 1 << 20, 16 << 20, 64 << 20, 1 << 30])
def test_geometry_satisfies_kernel_constraints(ring_bytes: int) -> None:
    block_size, block_nr, frame_size, frame_nr = re_.ring_geometry(ring_bytes)
    assert block_size % re_.PAGE_SIZE == 0 and block_size >= re_.PAGE_SIZE
    assert block_nr >= re_.MIN_BLOCKS
    assert frame_size % 16 == 0 and frame_size >= 48 + 16
    assert block_size % frame_size == 0
    assert frame_nr == (block_size // frame_size) * block_nr  # カーネルが EINVAL にする条件


def test_geometry_scales_with_request() -> None:
    small = re_.ring_geometry(16 << 20)
    big = re_.ring_geometry(64 << 20)
    assert small[0] * small[1] == 16 << 20
    assert big[0] * big[1] == 64 << 20


def test_geometry_shrinks_blocks_for_tiny_rings() -> None:
    block_size, block_nr, _, _ = re_.ring_geometry(256 * 1024)
    assert block_nr >= re_.MIN_BLOCKS and block_size * block_nr <= 256 * 1024


@pytest.mark.parametrize("kwargs", [
    {"ring_bytes": 0}, {"ring_bytes": -1}, {"block_size": 1000}, {"block_size": 0},
])
def test_invalid_geometry_rejected(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        RingEngine("lo", **kwargs)


@pytest.mark.parametrize("snaplen", [0, 13, 65536])
def test_invalid_snaplen_rejected(snaplen: int) -> None:
    with pytest.raises(ValueError):
        RingEngine("lo", snaplen=snaplen)


def test_invalid_retire_rejected() -> None:
    with pytest.raises(ValueError):
        RingEngine("lo", retire_ms=0)


def test_bad_filter_fails_at_construction() -> None:
    from netsentinel.core.errors import FilterError
    with pytest.raises(FilterError):
        RingEngine("lo", bpf_filter="tcp and and")


def test_open_unknown_interface() -> None:
    with pytest.raises(CaptureError, match="見つかりません"):
        RingEngine("x0", lookup=lambda _n: None).open()


@pytest.mark.parametrize("info", [fake_info(admin_up=False), fake_info(link_type=None)])
def test_open_refuses_non_capturable(info: InterfaceInfo) -> None:
    with pytest.raises(CaptureError, match="キャプチャ対象にできません"):
        RingEngine("fake0", lookup=lambda _n: info).open()


def test_recv_before_open_raises_and_close_is_idempotent() -> None:
    e = RingEngine("lo")
    with pytest.raises(CaptureError, match="open されていません"):
        e.recv(0)
    e.close()
    e.close()
    assert e.stats() == CaptureStats(0, 0, 0)


def test_satisfies_capture_engine_protocol() -> None:
    assert isinstance(RingEngine("lo"), CaptureEngine)
    assert isinstance(AutoEngine(RingEngine("lo"), AfPacketEngine("lo")), CaptureEngine)


# --- AutoEngine(フェイクで切り替えを検証) ---------------------------------------------


class _Fake:
    def __init__(self, *, fail: Exception | None = None, name: str = "fake") -> None:
        self.fail, self.name = fail, name
        self.n = {"ring": 7, "sock": 17}.get(name, 27)
        self.opened = self.closed = False
        self.ring_bytes = 4096

    def open(self) -> None:
        if self.fail:
            raise self.fail
        self.opened = True

    def close(self) -> None:
        self.closed = True

    def recv(self, timeout: float | None = None) -> RawFrame | None:
        return RawFrame(ts_ns=1, data=b"x" * 14, wire_len=14, cap_len=14, ifindex=1, iface=self.name)

    def stats(self) -> CaptureStats:
        return CaptureStats(self.n, self.n + 1, self.n + 2)


def test_auto_uses_primary_when_it_opens() -> None:
    p, f = _Fake(name="ring"), _Fake(name="sock")
    auto = AutoEngine(p, f)  # type: ignore[arg-type]
    auto.open()
    assert auto.mode == "ring" and p.opened and not f.opened
    frame = auto.recv(0)
    assert frame is not None and frame.iface == "ring"
    assert auto.stats() == CaptureStats(7, 8, 9)
    auto.close()
    assert p.closed and not f.closed


def test_auto_falls_back_on_capture_error(caplog: pytest.LogCaptureFixture) -> None:
    p, f = _Fake(fail=CaptureError("ENOMEM"), name="ring"), _Fake(name="sock")
    auto = AutoEngine(p, f)  # type: ignore[arg-type]
    with caplog.at_level("WARNING", logger="netsentinel.capture"):
        auto.open()
    assert auto.mode == "socket" and f.opened
    assert "ENOMEM" in caplog.text and "rmem_max" in caplog.text  # 劣化を黙らない
    frame = auto.recv(0)
    assert frame is not None and frame.iface == "sock"
    assert auto.stats() == CaptureStats(17, 18, 19)  # 切り替えたあとは、切り替え先の統計


def test_auto_does_not_mask_permission_error() -> None:
    p, f = _Fake(fail=CapturePermissionError("no CAP_NET_RAW")), _Fake()
    auto = AutoEngine(p, f)  # type: ignore[arg-type]
    with pytest.raises(CapturePermissionError):
        auto.open()
    assert not f.opened and auto.mode == "closed"


def test_auto_propagates_fallback_failure() -> None:
    p, f = _Fake(fail=CaptureError("a")), _Fake(fail=CaptureError("b"))
    with pytest.raises(CaptureError, match="b"):
        AutoEngine(p, f).open()  # type: ignore[arg-type]


def test_auto_state_errors() -> None:
    auto = AutoEngine(_Fake(), _Fake())  # type: ignore[arg-type]
    with pytest.raises(CaptureError, match="open されていません"):
        auto.recv(0)
    auto.open()
    with pytest.raises(CaptureError, match="すでに"):
        auto.open()
    auto.close()
    assert auto.stats() == CaptureStats(27, 28, 29)  # 閉じた後も最終値は読める


# --- lo での実機テスト ----------------------------------------------------------------


def _udp_dst_port(data: bytes) -> int | None:
    if len(data) < 38 or data[12:14] != b"\x08\x00" or data[14] != 0x45 or data[23] != 17:
        return None
    return struct.unpack("!H", data[36:38])[0]


@pytest.fixture
def udp_pair() -> Iterator[tuple[socket.socket, socket.socket, int]]:
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 26)
    try:
        yield rx, tx, rx.getsockname()[1]
    finally:
        rx.close()
        tx.close()


def _collect(engine: CaptureEngine, port: int, want: int, seconds: float = 3.0) -> list[RawFrame]:
    found: list[RawFrame] = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and len(found) < want:
        frame = engine.recv(timeout=0.1)
        if frame is not None and _udp_dst_port(frame.data) == port:
            found.append(frame)
    return found


@requires_capture
def test_ring_matches_socket_engine_observation(udp_pair: tuple[socket.socket, socket.socket, int]) -> None:
    _rx, tx, port = udp_pair
    with RingEngine("lo", snaplen=64) as ring, AfPacketEngine("lo", snaplen=64) as sock_engine:
        tx.sendto(b"A" * 400, ("127.0.0.1", port))
        a = _collect(ring, port, 2)
        b = _collect(sock_engine, port, 2)
    assert len(a) == len(b) == 2
    for ra, rb in zip(a, b, strict=True):  # 方向・長さ・内容がソケット方式と同一
        assert (ra.direction, ra.wire_len, ra.cap_len, ra.data, ra.ifindex, ra.link_type, ra.iface) == \
               (rb.direction, rb.wire_len, rb.cap_len, rb.data, rb.ifindex, rb.link_type, rb.iface)
    assert [f.direction for f in a] == [Direction.OUT, Direction.IN]
    assert a[0].wire_len == 14 + 20 + 8 + 400 and a[0].cap_len == len(a[0].data) == 64


@requires_capture
def test_ring_truncates_to_snaplen_even_without_filter(udp_pair: tuple[socket.socket, socket.socket, int]) -> None:
    _rx, tx, port = udp_pair
    with RingEngine("lo", snaplen=100) as ring:  # フィルタ無しでも snaplen で切れる(BPF ret snaplen)
        assert ring.bpf_program is not None and len(ring.bpf_program) == 1
        assert ring.bpf_program[0].k == 100  # "ret snaplen"
        tx.sendto(b"B" * 1000, ("127.0.0.1", port))
        frames = _collect(ring, port, 2)
    assert len(frames) == 2
    assert all(f.cap_len == len(f.data) == 100 and f.wire_len == 14 + 20 + 8 + 1000 for f in frames)


@requires_capture
def test_ring_small_frame_not_truncated(udp_pair: tuple[socket.socket, socket.socket, int]) -> None:
    _rx, tx, port = udp_pair
    with RingEngine("lo", snaplen=1500) as ring:
        tx.sendto(b"C" * 10, ("127.0.0.1", port))
        frames = _collect(ring, port, 2)
    assert len(frames) == 2 and all(f.wire_len == f.cap_len == 14 + 20 + 8 + 10 for f in frames)


@requires_capture
def test_ring_timestamp_is_kernel_time_near_now(udp_pair: tuple[socket.socket, socket.socket, int]) -> None:
    _rx, tx, port = udp_pair
    with RingEngine("lo") as ring:
        before = time.time_ns()
        tx.sendto(b"t", ("127.0.0.1", port))
        frames = _collect(ring, port, 2)
        after = time.time_ns()
    assert len(frames) == 2
    for f in frames:  # 送信前後の時刻に収まる(カーネルの受信時刻。recv 時刻ではない)
        assert before - 50_000_000 <= f.ts_ns <= after + 50_000_000


@requires_capture
def test_ring_bpf_filter_applies_in_kernel(udp_pair: tuple[socket.socket, socket.socket, int]) -> None:
    _rx, tx, port = udp_pair
    with RingEngine("lo", bpf_filter=f"udp and dst port {port}") as ring:
        tx.sendto(b"x", ("127.0.0.1", port))
        other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        other.bind(("127.0.0.1", 0))
        tx.sendto(b"y", ("127.0.0.1", other.getsockname()[1]))
        other.close()
        deadline = time.monotonic() + 1.0
        seen: list[RawFrame] = []
        while time.monotonic() < deadline:
            f = ring.recv(timeout=0.1)
            if f is not None:
                seen.append(f)
    assert len(seen) == 2 and all(_udp_dst_port(f.data) == port for f in seen)  # 他のポートは 1 つも来ない


@requires_capture
def test_ring_recv_none_on_timeout_and_zero_does_not_block() -> None:
    with RingEngine("lo", bpf_filter="udp and port 1") as ring:  # ほぼ何も来ないフィルタ
        start = time.monotonic()
        assert ring.recv(timeout=0.15) is None
        assert 0.1 <= time.monotonic() - start < 2
        start = time.monotonic()
        for _ in range(50):
            assert ring.recv(timeout=0) is None
            assert ring.recv(timeout=None) is None
        assert time.monotonic() - start < 2


@requires_capture
def test_ring_low_traffic_latency_bounded_by_retire_timeout(udp_pair: tuple[socket.socket, socket.socket, int]) -> None:
    _rx, tx, port = udp_pair
    with RingEngine("lo", retire_ms=20, bpf_filter=f"udp and dst port {port}") as ring:
        tx.sendto(b"z", ("127.0.0.1", port))  # 1 フレームだけ: ブロックは満ちないが retire で渡される
        start = time.monotonic()
        frame = ring.recv(timeout=1.0)
        elapsed = time.monotonic() - start
    assert frame is not None and elapsed < 0.5


@requires_capture
def test_ring_conservation_and_order_with_wraparound(udp_pair: tuple[socket.socket, socket.socket, int]) -> None:
    """リングを何周もさせる。受け取った + カーネルの drops == カーネルが見た数、順序は保たれる。"""
    _rx, tx, port = udp_pair
    total = 6000
    with RingEngine("lo", snaplen=64, ring_bytes=256 * 1024, block_size=64 * 1024,
                    bpf_filter=f"udp and dst port {port}") as ring:
        got: list[RawFrame] = []
        for i in range(total):
            tx.sendto(struct.pack("!I", i) + b"." * 60, ("127.0.0.1", port))
            if i % 100 == 99:  # 100 個送るごとに読み出す(リングは 256 KiB で、全部は入らない周回数)
                while (f := ring.recv(timeout=0)) is not None:
                    got.append(f)
        end = time.monotonic() + 3
        while time.monotonic() < end:
            f = ring.recv(timeout=0.1)
            if f is None:
                break
            got.append(f)
        stats = ring.stats()
    assert stats.kernel_seen == 2 * total  # OUT と IN の 2 回ずつ
    assert stats.frames_delivered + stats.kernel_drops == stats.kernel_seen  # 保存則
    assert stats.frames_delivered == len(got)
    for direction in (Direction.OUT, Direction.IN):
        seqs = [struct.unpack("!I", f.data[42:46])[0] for f in got if f.direction is direction]
        assert seqs == sorted(set(seqs))  # 重複なし・順序保存
    assert len(got) > total  # 十分な数が実際に流れた(何周もした)


@requires_capture
def test_ring_reports_kernel_drops_when_not_drained(udp_pair: tuple[socket.socket, socket.socket, int]) -> None:
    _rx, tx, port = udp_pair
    with RingEngine("lo", snaplen=64, ring_bytes=256 * 1024, block_size=64 * 1024,
                    bpf_filter=f"udp and dst port {port}") as ring:
        for i in range(20000):  # 一度も読まずに送る: リングが満ちて、カーネルが捨てて数える
            tx.sendto(struct.pack("!I", i) + b"." * 60, ("127.0.0.1", port))
        time.sleep(0.1)
        stats = ring.stats()
        assert stats.kernel_drops > 0
        assert stats.kernel_seen == 40000
        drained = 0
        while ring.recv(timeout=0.05) is not None:
            drained += 1
        final = ring.stats()
    assert drained + final.kernel_drops == 40000  # 取りこぼしは全部数えられている


@requires_capture
def test_ring_stats_after_close_reopen_and_double_open(udp_pair: tuple[socket.socket, socket.socket, int]) -> None:
    _rx, tx, port = udp_pair
    e = RingEngine("lo", bpf_filter=f"udp and dst port {port}")
    with e:
        with pytest.raises(CaptureError, match="すでに"):
            e.open()
        tx.sendto(b"q", ("127.0.0.1", port))
        assert len(_collect(e, port, 2)) == 2
        assert e.recv(timeout=0) is None  # 読み終えたブロックをカーネルに返す(= 次のブロックへ進む)
        assert e._blk == 1
    assert e.stats() == CaptureStats(2, 2, 0)  # 閉じた後も累積値を読める
    e.open()
    try:
        assert e.stats() == CaptureStats(0, 0, 0)  # 再 open でリセット(カーネルの値・受け取った数とも)
        assert e._blk == 0  # 新しいリングは 0 番ブロックから(前回の位置を引きずらない)
        tx.sendto(b"r", ("127.0.0.1", port))
        assert len(_collect(e, port, 2)) == 2  # ちゃんと受け取れる
    finally:
        e.close()
    with pytest.raises(CaptureError):
        e.recv(0)


@requires_capture
def test_ring_releases_resources_on_close() -> None:
    e = RingEngine("lo")
    e.open()
    sock, ring = e._sock, e._ring
    assert sock is not None and ring is not None
    e.close()
    assert sock.fileno() == -1 and ring.closed


@requires_capture
def test_ring_open_failure_releases_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    """リングの確保に失敗(巨大サイズ)しても、ソケットを漏らさず CaptureError になる。"""
    e = RingEngine("lo", ring_bytes=1 << 40)
    with pytest.raises(CaptureError, match="受信リング"):
        e.open()
    assert e._sock is None


@requires_capture
def test_ring_detects_corrupt_block() -> None:
    """カーネルの不変条件が破れた(=バグか破損)ときは、範囲外を読まずに CaptureError にする。"""
    with RingEngine("lo") as ring:
        mm = ring._ring
        assert mm is not None
        struct.pack_into("=IIII", mm, 8, re_.TP_STATUS_USER, 1, 48, 1 << 30)  # status, num_pkts, first, blk_len
        with pytest.raises(CaptureError, match="不正"):
            ring.recv(0)


@requires_capture
def test_ring_detects_frame_pointing_outside_block() -> None:
    with RingEngine("lo") as ring:
        mm = ring._ring
        assert mm is not None
        blk_len = 4096
        struct.pack_into("=IIII", mm, 8, re_.TP_STATUS_USER, 1, 48, blk_len)
        # 先頭フレーム: snaplen=100, mac=4090(ブロックの終端を越える)
        struct.pack_into("=IIIIIIHH", mm, 48, 0, 1, 2, 100, 100, 0, 4090, 0)
        with pytest.raises(CaptureError, match="不正"):
            ring.recv(0)


# --- 偽造したブロックでの境界(カーネルが壊れた・不正な値を返したときの防御)--------------------------


def _forge_block(mm, block_size: int, block: int, *, num_pkts: int, first: int, blk_len: int,
                 status: int = re_.TP_STATUS_USER) -> int:
    base = block * block_size
    struct.pack_into("=IIII", mm, base + 8, status, num_pkts, first, blk_len)
    return base


def _forge_pkt(mm, pos: int, *, next_off: int = 0, sec: int = 1, nsec: int = 2, snap: int, wire: int, mac: int = 80,
               pkttype: int = socket.PACKET_HOST, fill: bytes = b"\xab") -> None:
    struct.pack_into("=IIIIIIHH", mm, pos, next_off, sec, nsec, snap, wire, 0, mac, 0)
    struct.pack_into("=HHiHB", mm, pos + 48, 0, 0, 1, 1, pkttype)
    mm[pos + mac:pos + mac + snap] = fill * snap


@pytest.fixture
def quiet_ring() -> Iterator[RingEngine]:
    """何も来ないフィルタのリング(偽造したブロックを、カーネルと競合せずに読ませるため)。"""
    with RingEngine("lo", snaplen=64, ring_bytes=256 * 1024, block_size=64 * 1024, bpf_filter="udp and port 1") as ring:
        yield ring


@requires_capture
def test_ring_returns_and_skips_an_empty_block_and_wraps(quiet_ring: RingEngine) -> None:
    ring, (bs, nr, _, _) = quiet_ring, quiet_ring._geometry
    mm = quiet_ring._ring
    base = _forge_block(mm, bs, nr - 1, num_pkts=0, first=48, blk_len=100)
    ring._blk = nr - 1
    assert ring.recv(timeout=0) is None
    assert struct.unpack_from("=I", mm, base + 8)[0] == re_.TP_STATUS_KERNEL  # カーネルに返した
    assert ring._blk == 0  # 最後のブロックから 0 番へ折り返した


@requires_capture
@pytest.mark.parametrize(("first", "blk_len"), [(40, 4096), (100, 120), (47, 4096), (4096 - 58, 4096), (48, 48 + 58)])
def test_ring_rejects_bad_block_geometry(quiet_ring: RingEngine, first: int, blk_len: int) -> None:
    _forge_block(quiet_ring._ring, quiet_ring._geometry[0], 0, num_pkts=1, first=first, blk_len=blk_len)
    with pytest.raises(CaptureError, match="ブロックが不正"):
        quiet_ring.recv(timeout=0)


@requires_capture
def test_ring_accepts_the_smallest_valid_geometry(quiet_ring: RingEngine) -> None:
    mm = quiet_ring._ring
    _forge_block(mm, quiet_ring._geometry[0], 0, num_pkts=1, first=48, blk_len=48 + re_._PKT_SIZE + 80 + 14)
    _forge_pkt(mm, 48, snap=14, wire=14)
    frame = quiet_ring.recv(timeout=0)
    assert frame is not None and frame.cap_len == 14


@requires_capture
def test_ring_rejects_a_second_frame_that_starts_past_the_block_end(quiet_ring: RingEngine) -> None:
    mm = quiet_ring._ring
    _forge_block(mm, quiet_ring._geometry[0], 0, num_pkts=2, first=48, blk_len=200)
    _forge_pkt(mm, 48, next_off=150, snap=14, wire=14, mac=80)  # 次のフレームは 48+150=198(ヘッダが入りきらない)
    assert quiet_ring.recv(timeout=0) is not None
    with pytest.raises(CaptureError, match="位置が不正"):
        quiet_ring.recv(timeout=0)


@requires_capture
def test_ring_rejects_a_frame_body_past_the_block_end(quiet_ring: RingEngine) -> None:
    mm = quiet_ring._ring
    _forge_block(mm, quiet_ring._geometry[0], 0, num_pkts=1, first=48, blk_len=160)
    _forge_pkt(mm, 48, snap=40, wire=40, mac=80)  # 48 + 80 + 40 = 168 > 160
    with pytest.raises(CaptureError, match="本体が不正"):
        quiet_ring.recv(timeout=0)


@requires_capture
def test_ring_frame_body_may_end_exactly_at_the_block_end(quiet_ring: RingEngine) -> None:
    mm = quiet_ring._ring
    _forge_block(mm, quiet_ring._geometry[0], 0, num_pkts=1, first=48, blk_len=48 + 80 + 40)
    _forge_pkt(mm, 48, snap=40, wire=40, mac=80)
    frame = quiet_ring.recv(timeout=0)
    assert frame is not None and frame.data == b"\xab" * 40


@requires_capture
def test_ring_clamps_to_snaplen_and_keeps_the_original_wire_len(quiet_ring: RingEngine) -> None:
    mm = quiet_ring._ring
    _forge_block(mm, quiet_ring._geometry[0], 0, num_pkts=1, first=48, blk_len=1000)
    _forge_pkt(mm, 48, snap=100, wire=300)  # カーネルが snaplen(64)より多く渡してきた場合も、保存しない
    frame = quiet_ring.recv(timeout=0)
    assert frame is not None and frame.cap_len == len(frame.data) == 64 and frame.wire_len == 300


@requires_capture
def test_ring_wire_len_is_never_smaller_than_captured_bytes(quiet_ring: RingEngine) -> None:
    mm = quiet_ring._ring
    _forge_block(mm, quiet_ring._geometry[0], 0, num_pkts=1, first=48, blk_len=1000)
    _forge_pkt(mm, 48, snap=50, wire=10)
    frame = quiet_ring.recv(timeout=0)
    assert frame is not None and frame.cap_len == 50 and frame.wire_len == 50


@requires_capture
def test_ring_reads_several_frames_in_a_block_with_kernel_timestamps_and_directions(quiet_ring: RingEngine) -> None:
    mm = quiet_ring._ring
    _forge_block(mm, quiet_ring._geometry[0], 0, num_pkts=4, first=48, blk_len=2000)
    types = [socket.PACKET_HOST, socket.PACKET_OUTGOING, socket.PACKET_BROADCAST, socket.PACKET_OTHERHOST]
    for i, pt in enumerate(types):
        _forge_pkt(mm, 48 + 200 * i, next_off=200 if i < 3 else 0, sec=1000 + i, nsec=999_999_999 - i, snap=20 + i, wire=20 + i,
                   pkttype=pt, fill=bytes([i + 1]))
    got = [quiet_ring.recv(timeout=0) for _ in range(4)]
    assert all(f is not None for f in got)
    assert [f.direction for f in got] == [Direction.IN, Direction.OUT, Direction.OTHER, Direction.OTHER]
    assert [f.ts_ns for f in got] == [(1000 + i) * 10**9 + 999_999_999 - i for i in range(4)]
    assert [f.data for f in got] == [bytes([i + 1]) * (20 + i) for i in range(4)]
    assert quiet_ring.stats().frames_delivered == 4
    assert quiet_ring._blk == 0  # 4 個目を返した直後はまだ読み中のブロック
    assert quiet_ring.recv(timeout=0) is None and quiet_ring._blk == 1  # 次の recv で返して進む
    assert struct.unpack_from("=I", mm, 8)[0] == re_.TP_STATUS_KERNEL


@requires_capture
def test_ring_requests_exactly_the_geometry_it_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, ...]] = []
    real = re_._REQ3

    class Spy:
        size = real.size

        @staticmethod
        def pack(*args: int) -> bytes:
            calls.append(args)
            return real.pack(*args)

        unpack = staticmethod(real.unpack)

    monkeypatch.setattr(re_, "_REQ3", Spy)
    with RingEngine("lo", ring_bytes=2 * 1024 * 1024, block_size=256 * 1024, retire_ms=37) as ring:
        bs, nr, fs, fnr = ring._geometry
        assert calls == [(bs, nr, fs, fnr, 37, 0, 0)]  # retire_blk_tov, sizeof_priv, feature_req_word
        assert (bs, nr) == (256 * 1024, 8) and ring.ring_bytes == 2 * 1024 * 1024


def test_ring_engine_reports_mode_and_default_size() -> None:
    e = RingEngine("lo")
    assert e.mode == "ring" and e.ring_bytes == re_.DEFAULT_RING_BYTES == 16 * 1024 * 1024


# --- agent への組み込み(--ring-mb)---------------------------------------------------------------


def test_agent_ring_mb_option_flows_into_config_and_engine_choice() -> None:
    from pathlib import Path

    from netsentinel.agent import app
    parser = app.build_parser()
    args = parser.parse_args(["--allow", "lo"])
    assert args.ring_mb == app.DEFAULT_RING_MB == 16
    cfg = app.build_config(args, {}, 1000)
    assert cfg.ring_mb == 16
    args0 = parser.parse_args(["--allow", "lo", "--ring-mb", "0", "--run-dir", str(Path("/tmp/x"))])
    assert app.build_config(args0, {}, 1000).ring_mb == 0
    assert isinstance(app.make_engine("lo", 96, None, ring_mb=0), AfPacketEngine)
    auto = app.make_engine("lo", 96, "udp", ring_mb=8)
    assert isinstance(auto, AutoEngine) and auto._primary.ring_bytes == 8 * 1024 * 1024
    assert isinstance(app.make_engine("lo", 96, None), AutoEngine)  # 既定はリング(+ フォールバック)


@pytest.mark.parametrize("mb", [-1, 1025])
def test_agent_config_rejects_out_of_range_ring_mb(mb: int) -> None:
    from pathlib import Path

    from netsentinel.ipc.server import AgentConfig
    with pytest.raises(ValueError, match="ring_mb"):
        AgentConfig(run_dir=Path("/tmp/x"), allowed_interfaces=frozenset({"lo"}), allowed_uids=frozenset({1}), ring_mb=mb)
    AgentConfig(run_dir=Path("/tmp/x"), allowed_interfaces=frozenset({"lo"}), allowed_uids=frozenset({1}), ring_mb=0)
    AgentConfig(run_dir=Path("/tmp/x"), allowed_interfaces=frozenset({"lo"}), allowed_uids=frozenset({1}), ring_mb=1024)
