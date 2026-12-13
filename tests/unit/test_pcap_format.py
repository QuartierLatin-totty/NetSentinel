"""pcap / pcapng リーダの形式テスト。入力は pcap_builders で「仕様から手で」組んだバイト列。"""

from __future__ import annotations

import io
import random
from pathlib import Path

import pytest
from pcap_builders import (
    block, classic_file, end_option, epb, idb, option, shb, spb, u,
)

from netsentinel.core.errors import PcapError
from netsentinel.core.models import Direction, LinkType
from netsentinel.pcap import PcapReader
from netsentinel.pcap import formats as fmt


def read_all(raw: bytes) -> tuple[list, PcapReader]:
    reader = PcapReader(io.BytesIO(raw))
    return list(reader), reader


# ============ classic pcap ============

A = b"\xaa" * 60
B = b"\xbb" * 10


@pytest.mark.parametrize("order", ["little", "big"])
@pytest.mark.parametrize("nanosecond", [False, True])
def test_classic_all_four_magic_variants(order: str, nanosecond: bool) -> None:
    raw = classic_file([(1_700_000_000, 123456, A, 1500), (1_700_000_001, 7, B, 10)], order=order, nanosecond=nanosecond)
    frames, reader = read_all(raw)
    scale = 1 if nanosecond else 1000
    assert reader.format == "pcap" and reader.nanosecond is nanosecond and reader.snaplen == 65535
    assert [f.ts_ns for f in frames] == [1_700_000_000 * 10**9 + 123456 * scale, 1_700_000_001 * 10**9 + 7 * scale]
    assert [f.data for f in frames] == [A, B]
    assert [(f.wire_len, f.cap_len) for f in frames] == [(1500, 60), (10, 10)]
    assert all(f.link_type is LinkType.ETHERNET and f.direction is Direction.OTHER and f.ifindex == 0 for f in frames)
    assert reader.frames == 2 and not reader.truncated


@pytest.mark.parametrize(("number", "expected"), [(1, LinkType.ETHERNET), (101, LinkType.RAW_IP),
                                                  (228, LinkType.RAW_IP), (229, LinkType.RAW_IP)])
def test_classic_link_types(number: int, expected: LinkType) -> None:
    frames, reader = read_all(classic_file([(1, 0, B, 10)], linktype=number))
    assert reader.link_type is expected and frames[0].link_type is expected


def test_classic_link_type_ignores_fcs_bits_in_upper_field() -> None:
    """network フィールドの上位ビット(FCS 長などの拡張)は、リンク層の判定に使わない。"""
    _, reader = read_all(classic_file([], linktype=1 | 0x50000000))
    assert reader.link_type is LinkType.ETHERNET


@pytest.mark.parametrize("number", [0, 113, 127, 147])
def test_classic_unsupported_link_type_is_rejected_at_open(number: int) -> None:
    with pytest.raises(PcapError, match=f"LINKTYPE {number}"):
        PcapReader(io.BytesIO(classic_file([], linktype=number)))


def test_classic_zero_length_frame_and_zero_frames() -> None:
    frames, _ = read_all(classic_file([(5, 0, b"", 64)]))
    assert frames[0].data == b"" and frames[0].cap_len == 0 and frames[0].wire_len == 64
    frames, reader = read_all(classic_file([]))
    assert frames == [] and not reader.truncated


def test_classic_frac_beyond_one_second_does_not_crash() -> None:
    """壊れたファイルの ts_frac(マイクロ秒が 100 万以上)でも、例外にせず、そのまま計算する。"""
    frames, _ = read_all(classic_file([(1, 5_000_000, B, 10)]))
    assert frames[0].ts_ns == 1 * 10**9 + 5_000_000 * 1000


@pytest.mark.parametrize(("raw", "message"), [
    (b"", "4バイトに満たない"),
    (b"\x00\x01", "4バイトに満たない"),
    (b"NOPE" + b"\0" * 40, "pcap / pcapng ではありません"),
    (classic_file([])[:20], "途中で切れています"),
    (classic_file([], major=3), "未対応の pcap バージョン"),
    (classic_file([], major=1, minor=0), "未対応の pcap バージョン"),
])
def test_classic_bad_headers(raw: bytes, message: str) -> None:
    with pytest.raises(PcapError, match=message):
        PcapReader(io.BytesIO(raw))


def test_classic_incl_len_larger_than_orig_len_is_rejected() -> None:
    raw = classic_file([(1, 0, A, 60)])
    bad = raw[:24 + 12] + u(50, 4, "little") + raw[24 + 16:]  # orig_len を 50 に(incl_len=60 より小さい)
    with pytest.raises(PcapError, match="incl_len=60 > orig_len=50"):
        list(PcapReader(io.BytesIO(bad)))


def test_classic_oversized_record_is_rejected_without_allocating_it() -> None:
    """incl_len=4GiB-1 と書かれていても、読む前に上限で弾く(巨大なメモリ確保をしない)。"""
    huge = 0xFFFFFFFF
    raw = classic_file([]) + u(1, 4, "little") + u(0, 4, "little") + u(huge, 4, "little") + u(huge, 4, "little")
    with pytest.raises(PcapError, match="大きすぎます"):
        list(PcapReader(io.BytesIO(raw)))


def test_classic_max_size_record_is_accepted() -> None:
    data = b"x" * fmt.MAX_CAPLEN
    frames, _ = read_all(classic_file([(1, 0, data, fmt.MAX_CAPLEN)]))
    assert len(frames[0].data) == fmt.MAX_CAPLEN


@pytest.mark.parametrize("cut", [1, 5, 15, 16, 17, 40])
def test_classic_truncated_tail_is_tolerated(cut: int) -> None:
    """キャプチャ中にプロセスが死んだファイル: 完全なレコードまでを返し、truncated を立てる。"""
    raw = classic_file([(1, 0, A, 60), (2, 0, A, 60)])
    first_record_end = 24 + 16 + 60
    frames, reader = read_all(raw[:first_record_end + cut])
    assert len(frames) == 1 and reader.truncated


def test_classic_cut_exactly_on_record_boundary_is_not_truncated() -> None:
    raw = classic_file([(1, 0, A, 60), (2, 0, A, 60)])
    frames, reader = read_all(raw[:24 + 16 + 60])
    assert len(frames) == 1 and not reader.truncated


def test_reader_can_be_iterated_only_once() -> None:
    reader = PcapReader(io.BytesIO(classic_file([(1, 0, B, 10)])))
    list(reader)
    with pytest.raises(PcapError, match="1回しか"):
        iter(reader)


def test_reader_opens_paths_and_closes_its_own_file(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    path.write_bytes(classic_file([(1, 0, B, 10)]))
    with PcapReader(path) as reader:
        assert len(list(reader)) == 1
    assert reader._file.closed
    stream = io.BytesIO(classic_file([]))
    PcapReader(stream).close()
    assert not stream.closed  # 渡されたファイルオブジェクトは、閉じない


def test_reader_does_not_leak_file_when_header_is_bad(tmp_path: Path) -> None:
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"NOPENOPENOPE")
    with pytest.raises(PcapError):
        PcapReader(path)


def test_classic_many_records_across_chunk_boundaries() -> None:
    """1MiB のチャンク境界をまたいでも、レコードが欠けたり重なったりしない。"""
    records = [(i, i % 1000, bytes([i % 251]) * (1 + i % 1400), 1500) for i in range(3000)]
    frames, _ = read_all(classic_file(records))
    assert len(frames) == 3000
    assert all(f.data == r[2] and f.ts_ns == r[0] * 10**9 + r[1] * 1000 for f, r in zip(frames, records, strict=True))


# ============ pcapng ============


def test_pcapng_basic_with_name_direction_and_default_resolution() -> None:
    raw = shb() + idb(1, option(2, b"eth0") + end_option()) + epb(0, 1_700_000_000_123_456, A, 1500,
                                                                  option(2, u(1, 4, "little")) + end_option())
    frames, reader = read_all(raw)
    f = frames[0]
    assert reader.format == "pcapng"
    assert f.ts_ns == 1_700_000_000_123_456_000  # 既定の解像度はマイクロ秒
    assert (f.iface, f.direction, f.link_type, f.ifindex) == ("eth0", Direction.IN, LinkType.ETHERNET, 0)
    assert (f.data, f.cap_len, f.wire_len) == (A, 60, 1500)


@pytest.mark.parametrize(("tsresol", "ticks", "expected_ns"), [
    (6, 1_500_000, 1_500_000_000),  # µs
    (9, 1_500_000_000, 1_500_000_000),  # ns
    (3, 1500, 1_500_000_000),  # ms
    (0, 2, 2_000_000_000),  # 秒
    (12, 1_500_000_000_000, 1_500_000_000),  # ps → ns(切り捨て)
    (12, 1_999, 1),  # ps: 1999ps = 1ns(切り捨て)
    (0x80 | 10, 2048, 2_000_000_000),  # 2^-10 秒を単位に 2048 → 2 秒
    (0x80 | 0, 3, 3_000_000_000),  # 2^0 = 1 秒
])
def test_pcapng_timestamp_resolutions(tsresol: int, ticks: int, expected_ns: int) -> None:
    raw = shb() + idb(1, option(9, bytes([tsresol])) + end_option()) + epb(0, ticks, B)
    frames, _ = read_all(raw)
    assert frames[0].ts_ns == expected_ns


def test_pcapng_64bit_timestamp_uses_both_halves() -> None:
    ticks = (1 << 33) + 5  # 上位 32 ビットが 2
    frames, _ = read_all(shb() + idb(1, option(9, bytes([9])) + end_option()) + epb(0, ticks, B))
    assert frames[0].ts_ns == ticks


def test_pcapng_if_tsoffset_is_added() -> None:
    raw = shb() + idb(1, option(9, bytes([9])) + option(14, u(1000, 8, "little")) + end_option()) + epb(0, 5, B)
    frames, _ = read_all(raw)
    assert frames[0].ts_ns == 1000 * 10**9 + 5


@pytest.mark.parametrize(("flags", "expected"), [(0, Direction.OTHER), (1, Direction.IN), (2, Direction.OUT),
                                                 (3, Direction.OTHER), (0b101, Direction.IN)])
def test_pcapng_epb_flags_direction(flags: int, expected: Direction) -> None:
    raw = shb() + idb() + epb(0, 1, B, options=option(2, u(flags, 4, "little")) + end_option())
    assert read_all(raw)[0][0].direction is expected  # 下位2ビットだけを見る


@pytest.mark.parametrize("length", range(0, 9))
def test_pcapng_data_padding_for_every_remainder(length: int) -> None:
    data = bytes(range(1, length + 1))
    frames, _ = read_all(shb() + idb() + epb(0, 1, data) + epb(0, 2, data))
    assert [f.data for f in frames] == [data, data]


def test_pcapng_big_endian_section() -> None:
    raw = (shb("big") + idb(1, option(2, b"lo", "big") + end_option("big"), "big")
           + epb(0, 7, A, 100, option(2, u(2, 4, "big"), "big") + end_option("big"), "big"))
    f = read_all(raw)[0][0]
    assert (f.ts_ns, f.iface, f.direction, f.wire_len) == (7000, "lo", Direction.OUT, 100)


def test_pcapng_multiple_sections_with_different_endianness_reset_interfaces() -> None:
    raw = (shb("little") + idb(1, option(2, b"a") + end_option()) + epb(0, 1, A)
           + shb("big") + idb(101, option(2, b"b", "big") + end_option("big"), "big") + epb(0, 2, B, order="big"))
    frames, _ = read_all(raw)
    assert [(f.iface, f.link_type) for f in frames] == [("a", LinkType.ETHERNET), ("b", LinkType.RAW_IP)]


def test_pcapng_interface_number_resets_in_new_section() -> None:
    raw = shb() + idb() + epb(0, 1, A) + shb()  # 2つ目のセクションには IDB がない
    raw += epb(0, 2, A)
    with pytest.raises(PcapError, match="定義されていないインターフェース"):
        read_all(raw)


def test_pcapng_multiple_interfaces_and_link_types() -> None:
    raw = shb() + idb(1, option(2, b"eth0") + end_option()) + idb(101, option(2, b"wg0") + end_option()) \
        + epb(1, 1, B) + epb(0, 2, A)
    frames, _ = read_all(raw)
    assert [(f.iface, f.link_type, f.ifindex) for f in frames] == [("wg0", LinkType.RAW_IP, 1),
                                                                    ("eth0", LinkType.ETHERNET, 0)]


def test_pcapng_unsupported_link_type_frames_are_skipped_and_counted() -> None:
    raw = shb() + idb(113) + idb(1) + epb(0, 1, A) + epb(1, 2, B) + epb(0, 3, A)
    frames, reader = read_all(raw)
    assert [f.data for f in frames] == [B] and reader.skipped == 2


def test_pcapng_simple_packet_blocks_and_unknown_blocks_are_skipped() -> None:
    raw = (shb() + idb() + spb(A) + block(0x00000BAD, b"\1\2\3\4") + block(4, b"\0" * 8)  # 未知、NRB
           + block(5, b"\0" * 20) + epb(0, 9, B))  # ISB
    frames, reader = read_all(raw)
    assert [f.data for f in frames] == [B] and reader.skipped == 1  # SPB だけ数える(時刻がなく使えない)


def test_pcapng_options_with_odd_lengths_are_walked_correctly() -> None:
    options = option(1, b"x") + option(2, b"eth0x") + option(9, bytes([9])) + option(0xABCD, b"zzz") + end_option()
    frames, _ = read_all(shb(options=option(4, b"app") + end_option()) + idb(1, options) + epb(0, 5, B))
    assert frames[0].iface == "eth0x" and frames[0].ts_ns == 5


def test_pcapng_without_any_frames() -> None:
    frames, reader = read_all(shb() + idb())
    assert frames == [] and not reader.truncated


@pytest.mark.parametrize(("raw", "message"), [
    (shb(major=2), "未対応の pcapng バージョン"),
    (shb()[:8] + b"\x01\x02\x03\x04" + shb()[12:], "バイトオーダーマジック"),
    (shb() + block(1, b"\0" * 4), "IDB が短すぎます"),
    (shb() + idb() + epb(0, 1, A, orig=10), "cap_len=60 > orig_len=10"),
    (shb() + idb() + epb(5, 1, A), "定義されていないインターフェース 5"),
])
def test_pcapng_malformed_content(raw: bytes, message: str) -> None:
    with pytest.raises(PcapError, match=message):
        read_all(raw)


def test_pcapng_epb_cap_len_beyond_block_is_rejected() -> None:
    body = u(0, 4, "little") + u(0, 4, "little") + u(1, 4, "little") + u(100, 4, "little") + u(100, 4, "little") + b"\0" * 8
    with pytest.raises(PcapError, match="ブロック長を超えています"):
        read_all(shb() + idb() + block(6, body))


def test_pcapng_epb_oversize_cap_len_is_rejected() -> None:
    body = (u(0, 4, "little") + u(0, 4, "little") + u(1, 4, "little") + u(0xFFFFFFF0, 4, "little")
            + u(0xFFFFFFF0, 4, "little"))
    with pytest.raises(PcapError, match="大きすぎます"):
        read_all(shb() + idb() + block(6, body))


@pytest.mark.parametrize("total", [0, 4, 8, 13, 0xFFFFFFFF, fmt.MAX_BLOCK_LEN + 4])
def test_pcapng_bad_block_lengths_are_rejected_before_reading(total: int) -> None:
    raw = shb() + u(1, 4, "little") + u(total, 4, "little") + b"\0" * 16
    with pytest.raises(PcapError, match="ブロック長が不正"):
        read_all(raw)


def test_pcapng_trailer_mismatch_is_rejected() -> None:
    raw = shb() + idb()
    good = epb(0, 1, A)
    with pytest.raises(PcapError, match="先頭と末尾で長さが一致しません"):
        read_all(raw + good[:-4] + u(len(good) + 4, 4, "little"))


def test_pcapng_option_running_past_block_is_rejected() -> None:
    bad_options = u(2, 2, "little") + u(200, 2, "little") + b"abcd"  # 200 バイトと言いつつ 4 バイトしかない
    with pytest.raises(PcapError, match="オプションの長さ"):
        read_all(shb() + idb(1, bad_options))


@pytest.mark.parametrize("cut", [1, 3, 6, 11, 20, 40])
def test_pcapng_truncated_tail_is_tolerated(cut: int) -> None:
    base = shb() + idb() + epb(0, 1, A)
    frames, reader = read_all(base + epb(0, 2, A)[:cut])
    assert len(frames) == 1 and reader.truncated


def test_pcapng_truncated_inside_shb_is_tolerated() -> None:
    frames, reader = read_all(shb()[:15])
    assert frames == [] and reader.truncated


# ============ 信頼できない入力: 壊れたファイルで、PcapError 以外の例外や無限ループを起こさない ============


def _valid_files() -> list[bytes]:
    records = [(1_700_000_000 + i, i * 10, bytes([i]) * (5 + i * 7), 100 + i) for i in range(6)]
    ng = (shb(options=option(4, b"fuzz") + end_option()) + idb(1, option(2, b"eth0") + option(9, bytes([9])) + end_option())
          + idb(101) + b"".join(epb(i % 2, 1000 + i, bytes([i]) * (3 + i * 5), 80 + i * 5,
                                    option(2, u(1 + i % 2, 4, "little")) + end_option()) for i in range(6)))
    return [classic_file(records), classic_file(records, order="big", nanosecond=True), ng]


def test_fuzz_mutated_files_raise_only_pcap_error() -> None:
    rng = random.Random(20261116)
    checked = 0
    for original in _valid_files():
        for _ in range(1500):
            raw = bytearray(original)
            for _ in range(rng.randint(1, 4)):
                pos = rng.randrange(len(raw))
                kind = rng.random()
                if kind < 0.6:
                    raw[pos] = rng.randrange(256)
                elif kind < 0.8:
                    del raw[pos:pos + rng.randint(1, 12)]
                else:
                    raw[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
            try:
                with PcapReader(io.BytesIO(bytes(raw))) as reader:
                    for frame in reader:
                        assert frame.cap_len == len(frame.data) <= frame.wire_len
            except PcapError:
                pass
            checked += 1
    assert checked == 4500
