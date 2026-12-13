"""pcap / pcapng ライタのテスト: 手組みの期待バイト列との完全一致、往復、外部の `file` コマンドによる確認。"""

from __future__ import annotations

import io
import os
import random
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from pcap_builders import classic_file, end_option, epb, idb, option, shb, u

from netsentinel.core.errors import PcapError
from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.pcap import PcapNgWriter, PcapReader, PcapWriter, open_writer


def frame(data: bytes = b"\x01\x02\x03\x04\x05", *, ts_ns: int = 1_700_000_000_000_000_123, wire_len: int | None = None,
          link_type: LinkType = LinkType.ETHERNET, direction: Direction = Direction.OTHER, iface: str = "",
          ifindex: int = 0) -> RawFrame:
    return RawFrame(ts_ns=ts_ns, data=data, wire_len=len(data) if wire_len is None else wire_len, cap_len=len(data),
                    ifindex=ifindex, link_type=link_type, direction=direction, iface=iface)


def written(writer_factory, frames: list[RawFrame]) -> bytes:
    buf = io.BytesIO()
    with writer_factory(buf) as w:
        for f in frames:
            w.write(f)
    return buf.getvalue()


# ============ 期待バイト列との完全一致(第二の実装との照合) ============


def test_classic_nanosecond_bytes_match_hand_built_file() -> None:
    f1, f2 = frame(b"abc", ts_ns=5 * 10**9 + 7, wire_len=100), frame(b"", ts_ns=6 * 10**9)
    got = written(lambda b: PcapWriter(b, snaplen=1000), [f1, f2])
    assert got == classic_file([(5, 7, b"abc", 100), (6, 0, b"", 0)], nanosecond=True, snaplen=1000)


def test_classic_microsecond_bytes_floor_the_fraction() -> None:
    got = written(lambda b: PcapWriter(b, nanosecond=False), [frame(b"abc", ts_ns=5 * 10**9 + 1999)])
    assert got == classic_file([(5, 1, b"abc", 3)], snaplen=262144)  # 1999ns → 1µs(切り捨て)


def test_classic_raw_ip_link_type_in_header() -> None:
    got = written(lambda b: PcapWriter(b, link_type=LinkType.RAW_IP), [frame(link_type=LinkType.RAW_IP)])
    assert got[20:24] == u(101, 4, "little")


def test_pcapng_bytes_match_hand_built_file() -> None:
    f = frame(b"abcde", ts_ns=1_700_000_000_000_000_123, wire_len=1500, direction=Direction.OUT, iface="lo", ifindex=1)
    got = written(PcapNgWriter, [f])
    expected = (shb(options=option(4, b"NetSentinel") + end_option())
                + idb(1, option(2, b"lo") + option(9, bytes([9])) + end_option(), snaplen=262144)
                + epb(0, 1_700_000_000_000_000_123, b"abcde", 1500, option(2, u(2, 4, "little")) + end_option()))
    assert got == expected


def test_pcapng_other_direction_writes_no_flags_option() -> None:
    got = written(PcapNgWriter, [frame(b"abcd")])
    expected = (shb(options=option(4, b"NetSentinel") + end_option())
                + idb(1, option(9, bytes([9])) + end_option(), snaplen=262144) + epb(0, 1_700_000_000_000_000_123, b"abcd"))
    assert got == expected


def test_pcapng_creates_one_interface_per_distinct_ifindex_name_linktype() -> None:
    frames = [frame(iface="eth0", ifindex=2), frame(iface="lo", ifindex=1), frame(iface="eth0", ifindex=2),
              frame(iface="wg0", ifindex=9, link_type=LinkType.RAW_IP)]
    raw = written(PcapNgWriter, frames)
    with PcapReader(io.BytesIO(raw)) as reader:
        out = list(reader)
    assert [(f.ifindex, f.iface, f.link_type) for f in out] == [
        (0, "eth0", LinkType.ETHERNET), (1, "lo", LinkType.ETHERNET), (0, "eth0", LinkType.ETHERNET),
        (2, "wg0", LinkType.RAW_IP)]
    assert len(_interface_description_blocks(raw)) == 3  # eth0 / lo / wg0 の3つ(同じ組は再利用)


def _interface_description_blocks(raw: bytes) -> list[int]:
    """ブロック列を先頭から辿り、IDB(type=1)の位置を返す(バイト列の中の偶然の一致を拾わないため)。"""
    pos, found = 0, []
    while pos < len(raw):
        btype, total = int.from_bytes(raw[pos:pos + 4], "little"), int.from_bytes(raw[pos + 4:pos + 8], "little")
        if btype == 1:
            found.append(pos)
        pos += total
    return found


# ============ 切り詰め・入力検査 ============


@pytest.mark.parametrize("make", [PcapWriter, PcapNgWriter])
def test_snaplen_clips_data_but_keeps_wire_len(make) -> None:
    raw = written(lambda b: make(b, snaplen=4), [frame(b"abcdefgh", wire_len=800)])
    f = list(PcapReader(io.BytesIO(raw)))[0]
    assert (f.data, f.cap_len, f.wire_len) == (b"abcd", 4, 800)


@pytest.mark.parametrize("snaplen", [0, -1, 262145])
def test_invalid_snaplen_is_rejected(snaplen: int) -> None:
    with pytest.raises(PcapError, match="snaplen"):
        PcapWriter(io.BytesIO(), snaplen=snaplen)


def test_classic_rejects_other_link_type() -> None:
    with PcapWriter(io.BytesIO()) as w, pytest.raises(PcapError, match="リンク層は ETHERNET"):
        w.write(frame(link_type=LinkType.RAW_IP))


@pytest.mark.parametrize("make", [PcapWriter, PcapNgWriter])
@pytest.mark.parametrize("ts_ns", [-1, (0xFFFFFFFF + 1) * 10**9])
def test_out_of_range_timestamps_are_rejected(make, ts_ns: int) -> None:
    with make(io.BytesIO()) as w, pytest.raises(PcapError, match="時刻"):
        w.write(frame(ts_ns=ts_ns))


@pytest.mark.parametrize("make", [PcapWriter, PcapNgWriter])
def test_max_representable_timestamp_round_trips(make) -> None:
    ts = 0xFFFFFFFF * 10**9 + 999_999_999
    f = list(PcapReader(io.BytesIO(written(make, [frame(ts_ns=ts)]))))[0]
    assert f.ts_ns == ts


# ============ ファイルの作り方(権限・上書き・エラー) ============


@pytest.mark.parametrize("make", [PcapWriter, PcapNgWriter])
def test_new_file_is_private_and_never_overwritten(tmp_path: Path, make) -> None:
    path = tmp_path / "cap.pcap"
    with make(path) as w:
        w.write(frame())
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(PcapError, match="上書きしません"):
        make(path)
    assert len(list(PcapReader(path))) == 1  # 既存の中身は無傷


def test_file_mode_is_private_even_with_permissive_umask(tmp_path: Path) -> None:
    old = os.umask(0)
    try:
        PcapWriter(tmp_path / "x.pcap").close()
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "x.pcap").stat().st_mode) == 0o600


def test_missing_directory_is_a_pcap_error(tmp_path: Path) -> None:
    with pytest.raises(PcapError, match="ファイルを作れません"):
        PcapWriter(tmp_path / "no" / "such" / "x.pcap")


def test_writer_counters_and_closed_behavior() -> None:
    buf = io.BytesIO()
    w = PcapWriter(buf)
    w.write(frame(b"abc"))
    assert w.frames_written == 1 and w.bytes_written == 24 + 16 + 3
    w.close()
    w.close()  # 何度閉じてもよい
    with pytest.raises(PcapError, match="閉じた"):
        w.write(frame())
    assert not buf.closed  # 渡されたストリームは閉じない


def test_write_failure_becomes_pcap_error() -> None:
    class Full(io.BytesIO):
        def write(self, _b) -> int:  # type: ignore[override]
            raise OSError(28, "No space left on device")

    with pytest.raises(PcapError, match="書き込みに失敗"):
        PcapWriter(Full())


def test_open_writer_selects_format_and_rejects_unknown(tmp_path: Path) -> None:
    assert isinstance(open_writer(tmp_path / "a.pcap"), PcapWriter)
    assert isinstance(open_writer(tmp_path / "a.pcapng", file_format="pcapng"), PcapNgWriter)
    with pytest.raises(PcapError, match="未対応の形式"):
        open_writer(tmp_path / "x", file_format="zip")


# ============ 往復(書いて読むと元に戻る) ============


def random_frames(rng: random.Random, count: int, *, with_meta: bool) -> list[RawFrame]:
    out = []
    names = ["eth0", "lo", "wlan0", ""]
    for _ in range(count):
        size = rng.choice([0, 1, 2, 3, 4, 5, 14, 60, 61, 62, 63, 1514, 9000])
        out.append(frame(
            bytes(rng.randrange(256) for _ in range(size)),
            ts_ns=rng.randrange(0, 4_000_000_000 * 10**9), wire_len=size + rng.choice([0, 0, 4, 100]),
            link_type=rng.choice([LinkType.ETHERNET, LinkType.RAW_IP]) if with_meta else LinkType.ETHERNET,
            direction=rng.choice(list(Direction)) if with_meta else Direction.OTHER,
            iface=rng.choice(names) if with_meta else "", ifindex=0))
    return out


def test_roundtrip_classic_nanosecond_is_exact() -> None:
    frames = random_frames(random.Random(1), 400, with_meta=False)
    assert list(PcapReader(io.BytesIO(written(PcapWriter, frames)))) == frames


def test_roundtrip_classic_microsecond_loses_only_sub_microsecond_digits() -> None:
    frames = random_frames(random.Random(2), 300, with_meta=False)
    out = list(PcapReader(io.BytesIO(written(lambda b: PcapWriter(b, nanosecond=False), frames))))
    assert [f.ts_ns for f in out] == [f.ts_ns // 1000 * 1000 for f in frames]
    assert [(f.data, f.wire_len) for f in out] == [(f.data, f.wire_len) for f in frames]


def test_roundtrip_pcapng_preserves_everything_but_ifindex_numbering() -> None:
    frames = random_frames(random.Random(3), 500, with_meta=True)
    out = list(PcapReader(io.BytesIO(written(PcapNgWriter, frames))))
    key = lambda f: (f.ts_ns, f.data, f.wire_len, f.cap_len, f.link_type, f.direction, f.iface)  # noqa: E731
    assert [key(f) for f in out] == [key(f) for f in frames]


def test_roundtrip_through_real_files_with_path_api(tmp_path: Path) -> None:
    frames = random_frames(random.Random(4), 100, with_meta=True)
    with open_writer(tmp_path / "a.pcapng", file_format="pcapng") as w:
        for f in frames:
            w.write(f)
    with PcapReader(tmp_path / "a.pcapng") as r:
        assert len(list(r)) == 100


# ============ 外部のツールによる確認 ============


@pytest.mark.skipif(shutil.which("file") is None, reason="file コマンドが必要")
def test_file_command_recognizes_our_output(tmp_path: Path) -> None:
    """独立した実装(libmagic)が、私たちの書いたファイルを pcap / pcapng として、正しい属性で認識する。"""
    def describe(name: str, make, link=LinkType.ETHERNET) -> str:
        path = tmp_path / name
        with make(path) as w:
            w.write(frame(link_type=link))
        return subprocess.run(["file", "-b", str(path)], capture_output=True, text=True, check=True).stdout

    ns = describe("a.pcap", PcapWriter)
    assert "pcap capture file" in ns and "nanosecond" in ns and "little-endian" in ns
    assert "version 2.4" in ns and "Ethernet" in ns and "capture length 262144" in ns
    us = describe("b.pcap", lambda p: PcapWriter(p, nanosecond=False))
    assert "microsecond" in us
    assert "(Raw IP," in describe("c.pcap", lambda p: PcapWriter(p, link_type=LinkType.RAW_IP), LinkType.RAW_IP)
    ng = describe("e.pcapng", PcapNgWriter)
    assert "pcapng capture file" in ng and "version 1.0" in ng
