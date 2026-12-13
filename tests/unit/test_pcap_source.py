"""PcapFileSource(ファイル → FrameSource)のテスト。"""

from __future__ import annotations

import io

import pytest
from filter_cases import CASES
from pcap_builders import classic_file
from pktbuilder import CORPUS

from netsentinel.bpf import FrameFilter
from netsentinel.core.errors import FilterError, PcapError, SourceExhausted
from netsentinel.core.interfaces import FrameSource
from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.pcap import PcapFileSource, PcapWriter


def pcap_bytes(frames: list[RawFrame], link_type: LinkType = LinkType.ETHERNET) -> io.BytesIO:
    buf = io.BytesIO()
    w = PcapWriter(buf, link_type=link_type)
    for f in frames:
        w.write(f)
    w.flush()
    return io.BytesIO(buf.getvalue())


def mk(i: int, size: int = 100, ts_ms: int | None = None, data: bytes | None = None,
       link_type: LinkType = LinkType.ETHERNET) -> RawFrame:
    data = data if data is not None else i.to_bytes(4, "big") + bytes(size - 4)
    ts = (1_700_000_000_000 + (i if ts_ms is None else ts_ms)) * 1_000_000
    return RawFrame(ts_ns=ts, data=data, wire_len=len(data), cap_len=len(data), ifindex=0, link_type=link_type,
                    direction=Direction.OTHER)


def drain(source: PcapFileSource) -> list:
    out = []
    while True:
        try:
            batch = source.recv_batch(timeout=0.1)
        except SourceExhausted:
            return out
        if batch is not None:
            out.append(batch)


def test_it_satisfies_the_frame_source_protocol() -> None:
    assert isinstance(PcapFileSource(pcap_bytes([])), FrameSource)


def test_batches_by_frame_count_preserve_order_and_sequence() -> None:
    source = PcapFileSource(pcap_bytes([mk(i) for i in range(10)]), batch_max_frames=4)
    batches = drain(source)
    assert [len(b.frames) for b in batches] == [4, 4, 2]
    assert [b.batch_seq for b in batches] == [1, 2, 3]
    assert [int.from_bytes(f.data[:4], "big") for b in batches for f in b.frames] == list(range(10))
    assert all(b.kernel_drops == 0 and b.agent_drops == 0 for b in batches)
    stats = source.stats()
    assert (stats.batches, stats.frames, stats.total_drops, stats.lost_batches) == (3, 10, 0, 0)


def test_batches_by_byte_budget() -> None:
    source = PcapFileSource(pcap_bytes([mk(i, size=1000) for i in range(10)]), batch_max_bytes=2500)
    assert [len(b.frames) for b in drain(source)] == [3, 3, 3, 1]  # 1000 B を足して 2500 B 以上になった時点で区切る


def test_exhaustion_is_signalled_after_the_last_batch_and_stays_exhausted() -> None:
    source = PcapFileSource(pcap_bytes([mk(0), mk(1)]))
    assert len(source.recv_batch(timeout=0).frames) == 2
    for _ in range(3):
        with pytest.raises(SourceExhausted):
            source.recv_batch(timeout=0)


def test_empty_file_is_immediately_exhausted() -> None:
    with pytest.raises(SourceExhausted):
        PcapFileSource(pcap_bytes([])).recv_batch(timeout=0)


def test_truncated_file_delivers_whole_records_then_exhausts_and_reports() -> None:
    raw = classic_file([(1, 0, b"x" * 50, 50), (2, 0, b"y" * 50, 50)])
    source = PcapFileSource(io.BytesIO(raw[:-10]))
    assert [len(b.frames) for b in drain(source)] == [1]
    assert source.reader.truncated


def test_iface_name_fills_only_empty_names() -> None:
    source = PcapFileSource(pcap_bytes([mk(0)]), iface="replay0")
    assert source.recv_batch(timeout=0).frames[0].iface == "replay0"


def test_closed_source_refuses_to_read() -> None:
    source = PcapFileSource(pcap_bytes([mk(0)]))
    source.close()
    source.close()
    with pytest.raises(PcapError, match="閉じた"):
        source.recv_batch(timeout=0)


@pytest.mark.parametrize("kwargs", [{"batch_max_frames": 0}, {"batch_max_bytes": 0}, {"speed": 0}, {"speed": -1.0}])
def test_invalid_arguments(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        PcapFileSource(pcap_bytes([]), **kwargs)


# ============ フィルタ(BPF 式をファイルに適用) ============


def corpus_source(expression: str) -> PcapFileSource:
    frames = [RawFrame(ts_ns=1_700_000_000 * 10**9 + i, data=p.frame, wire_len=len(p.frame), cap_len=len(p.frame),
                       ifindex=0, link_type=LinkType.ETHERNET) for i, p in enumerate(CORPUS)]
    return PcapFileSource(pcap_bytes(frames), frame_filter=FrameFilter(expression), batch_max_frames=3)


@pytest.mark.parametrize("expression", sorted(CASES))
def test_filter_over_a_file_matches_the_hand_written_expectation_table(expression: str) -> None:
    """カーネル向けテストと同じ、手書きの期待表(filter_cases)で、ファイルへの適用も検証する。"""
    source = corpus_source(expression)
    kept = [f.data for b in drain(source) for f in b.frames]
    expected = [p.frame for p in CORPUS if p.name in CASES[expression]]
    assert kept == expected
    assert source.filtered_out == len(CORPUS) - len(expected)


def test_filter_error_is_reported_when_the_filter_is_built() -> None:
    with pytest.raises(FilterError):
        FrameFilter("tcp port abc")


def test_filter_chooses_the_program_by_each_frames_link_type() -> None:
    eth = CORPUS[0]
    assert eth.family == 4
    raw = mk(0, data=eth.ip_packet, link_type=LinkType.RAW_IP)
    f = FrameFilter("ip")
    assert f(raw) and f(mk(1, data=eth.frame))
    assert not FrameFilter("ip6")(raw)


def test_filter_valid_only_for_some_link_types_fails_loudly_on_the_other() -> None:
    f = FrameFilter("arp")  # arp は Ethernet でだけ意味がある
    assert not f(mk(0, data=CORPUS[0].frame))
    with pytest.raises(FilterError, match="RAW_IP"):
        f(mk(1, data=CORPUS[0].ip_packet, link_type=LinkType.RAW_IP))


def test_filtering_everything_out_ends_as_exhausted_without_an_empty_batch() -> None:
    source = corpus_source("port 9999")
    with pytest.raises(SourceExhausted):
        source.recv_batch(timeout=0)
    assert source.filtered_out == len(CORPUS)


# ============ 再生速度 ============


class FakeTime:
    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def paced(speed: float, ts_ms: list[int], **kw) -> tuple[PcapFileSource, FakeTime]:
    t = FakeTime()
    frames = [mk(i, ts_ms=ms) for i, ms in enumerate(ts_ms)]
    return PcapFileSource(pcap_bytes(frames), speed=speed, clock=t.clock, sleep=t.sleep, **kw), t


def test_realtime_replay_waits_for_the_recorded_gaps() -> None:
    source, t = paced(1.0, [0, 0, 500, 500, 2000])
    batches = []
    while True:
        try:
            batches.append(source.recv_batch(timeout=None))
        except SourceExhausted:
            break
    assert [len(b.frames) for b in batches] == [2, 2, 1]  # 同時刻のものは1バッチにまとまる
    assert t.sleeps == pytest.approx([0.5, 1.5])  # 最初は待たない / 0→0.5 秒 / 0.5→2.0 秒
    assert t.now == pytest.approx(100.0 + 2.0)


def test_speed_factor_scales_the_waiting() -> None:
    source, t = paced(4.0, [0, 1000, 2000])
    for _ in range(3):
        source.recv_batch(timeout=None)
    assert t.now == pytest.approx(100.0 + 2.0 / 4.0)


def test_when_next_frame_is_not_due_within_timeout_it_returns_none_and_keeps_the_frame() -> None:
    source, t = paced(1.0, [0, 3000])
    assert len(source.recv_batch(timeout=0.1).frames) == 1  # 最初の1つ
    assert source.recv_batch(timeout=1.0) is None  # 3 秒先のフレームは、1 秒待っても出てこない
    assert t.sleeps[-1] == pytest.approx(1.0)
    assert source.recv_batch(timeout=1.0) is None
    batch = source.recv_batch(timeout=1.5)  # 合計 3 秒経過
    assert batch is not None and int.from_bytes(batch.frames[0].data[:4], "big") == 1  # 失われず、順序もそのまま


def test_out_of_order_timestamps_do_not_wait_negative_time() -> None:
    source, t = paced(1.0, [1000, 0, 500])
    for _ in range(2):
        try:
            source.recv_batch(timeout=None)
        except SourceExhausted:
            break
    assert all(s >= 0 for s in t.sleeps)
