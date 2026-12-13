"""PcapSink(保存・ローテーション・古いファイルの削除)のテスト。"""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from netsentinel.core.errors import PcapError
from netsentinel.core.interfaces import FrameSink
from netsentinel.core.models import Direction, FrameBatch, LinkType, RawFrame
from netsentinel.pcap import PcapReader, PcapSink


def mk(i: int, size: int = 200, link_type: LinkType = LinkType.ETHERNET, iface: str = "") -> RawFrame:
    data = i.to_bytes(4, "big") + bytes([i % 251]) * (size - 4)
    return RawFrame(ts_ns=1_700_000_000 * 10**9 + i, data=data, wire_len=size, cap_len=size, ifindex=1,
                    link_type=link_type, direction=Direction.IN, iface=iface)


def batch(frames: list[RawFrame], seq: int = 1) -> FrameBatch:
    return FrameBatch(batch_seq=seq, kernel_drops=0, agent_drops=0, frames=tuple(frames))


def read_ids(path: Path) -> list[int]:
    with PcapReader(path) as r:
        return [int.from_bytes(f.data[:4], "big") for f in r]


def test_it_satisfies_the_frame_sink_protocol(tmp_path: Path) -> None:
    assert isinstance(PcapSink(tmp_path / "a.pcap"), FrameSink)


def test_single_file_mode_writes_exactly_the_given_path(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "out.pcap")
    sink.handle(batch([mk(0), mk(1)]))
    sink.handle(batch([mk(2)], seq=2))
    sink.close()
    assert sink.paths == [tmp_path / "out.pcap"] and sink.frames_written == 3
    assert read_ids(tmp_path / "out.pcap") == [0, 1, 2]


def test_no_file_is_created_if_no_frame_arrives(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "out.pcap")
    sink.handle(batch([]))
    sink.close()
    assert not (tmp_path / "out.pcap").exists() and sink.current_path is None


def test_file_is_readable_after_each_batch_without_close(tmp_path: Path) -> None:
    """バッチごとに flush するので、プロセスが落ちても書いた分は読める(= 途中経過を見られる)。"""
    sink = PcapSink(tmp_path / "out.pcap")
    sink.handle(batch([mk(0), mk(1)]))
    with PcapReader(tmp_path / "out.pcap") as r:
        assert len(list(r)) == 2 and not r.truncated
    sink.close()


def test_rotation_by_size_keeps_every_frame_in_order(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "cap.pcap", max_bytes_per_file=2000)
    for i in range(0, 50, 5):
        sink.handle(batch([mk(j) for j in range(i, i + 5)], seq=i))
    sink.close()
    assert len(sink.paths) > 3
    assert [p.name for p in sink.paths] == [f"cap-{n:05d}.pcap" for n in range(1, len(sink.paths) + 1)]
    ids = [i for p in sink.paths for i in read_ids(p)]
    assert ids == list(range(50))
    for p in sink.paths:
        assert p.stat().st_size <= 2000  # 1フレームも入っていないファイルを除き、上限を超えない


def test_a_single_frame_larger_than_the_limit_is_still_written(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "cap.pcap", max_bytes_per_file=1024)
    sink.handle(batch([mk(0, size=5000), mk(1, size=5000)]))
    sink.close()
    assert [read_ids(p) for p in sink.paths] == [[0], [1]]


def test_max_files_deletes_the_oldest_and_keeps_the_newest(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "cap.pcap", max_bytes_per_file=1500, max_files=3)
    for i in range(40):
        sink.handle(batch([mk(i)], seq=i))
    sink.close()
    on_disk = sorted(p.name for p in tmp_path.iterdir())
    assert len(on_disk) == 3 and on_disk == [p.name for p in sink.paths]
    assert sink.files_deleted == sink_total_files(sink) - 3
    kept = [i for p in sink.paths for i in read_ids(p)]
    assert kept == list(range(40 - len(kept), 40))  # 残っているのは、一番新しい連続した範囲


def sink_total_files(sink: PcapSink) -> int:
    return len(sink.paths) + sink.files_deleted


def test_numbering_continues_after_restart_without_overwriting(tmp_path: Path) -> None:
    first = PcapSink(tmp_path / "cap.pcap", max_bytes_per_file=1500)
    for i in range(10):
        first.handle(batch([mk(i)]))
    first.close()
    before = sorted(p.name for p in tmp_path.iterdir())
    second = PcapSink(tmp_path / "cap.pcap", max_bytes_per_file=1500)
    second.handle(batch([mk(100)]))
    second.close()
    assert second.paths[0].name == f"cap-{len(before) + 1:05d}.pcap"
    assert all((tmp_path / name).exists() for name in before)


def test_classic_rotates_when_link_type_changes(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "cap.pcap", max_bytes_per_file=1_000_000)
    sink.handle(batch([mk(0), mk(1), mk(2, link_type=LinkType.RAW_IP), mk(3, link_type=LinkType.RAW_IP), mk(4)]))
    sink.close()
    assert [read_ids(p) for p in sink.paths] == [[0, 1], [2, 3], [4]]


def test_classic_single_file_mode_refuses_mixed_link_types(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "x.pcap")
    with pytest.raises(PcapError, match="混在"):
        sink.handle(batch([mk(0), mk(1, link_type=LinkType.RAW_IP)]))
    sink.close()


def test_pcapng_holds_mixed_links_directions_and_names_in_one_file(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "x.pcapng", file_format="pcapng")
    sink.handle(batch([mk(0, iface="eth0"), mk(1, link_type=LinkType.RAW_IP, iface="wg0")]))
    sink.close()
    with PcapReader(tmp_path / "x.pcapng") as r:
        got = [(f.iface, f.link_type, f.direction) for f in r]
    assert got == [("eth0", LinkType.ETHERNET, Direction.IN), ("wg0", LinkType.RAW_IP, Direction.IN)]


def test_sink_snaplen_clips_stored_bytes(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "x.pcap", snaplen=64)
    sink.handle(batch([mk(0, size=500)]))
    sink.close()
    with PcapReader(tmp_path / "x.pcap") as r:
        f = next(iter(r))
    assert (f.cap_len, f.wire_len) == (64, 500)


def test_permissions_files_0600_and_new_directories_0700(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "new" / "dir" / "cap.pcap")
    sink.handle(batch([mk(0)]))
    sink.close()
    assert stat.S_IMODE((tmp_path / "new" / "dir").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "new" / "dir" / "cap.pcap").stat().st_mode) == 0o600


def test_existing_file_is_not_overwritten_in_single_mode(tmp_path: Path) -> None:
    (tmp_path / "x.pcap").write_bytes(b"precious")
    with pytest.raises(PcapError, match="上書きしません"):  # 開始前に分かる
        PcapSink(tmp_path / "x.pcap")
    assert (tmp_path / "x.pcap").read_bytes() == b"precious"


def test_close_is_idempotent_and_handle_after_close_fails(tmp_path: Path) -> None:
    sink = PcapSink(tmp_path / "x.pcap")
    sink.close()
    sink.close()
    with pytest.raises(PcapError, match="閉じた"):
        sink.handle(batch([mk(0)]))


@pytest.mark.parametrize("kwargs", [{"max_bytes_per_file": 10}, {"max_files": 2}, {"max_bytes_per_file": 2000, "max_files": 0},
                                    {"file_format": "zip"}])
def test_invalid_configuration(tmp_path: Path, kwargs: dict) -> None:
    with pytest.raises(PcapError):
        PcapSink(tmp_path / "x.pcap", **kwargs)
