"""ipc.wire のテスト。特権もネットワークも不要。"""

from __future__ import annotations

import struct

import pytest

from netsentinel.core.models import Direction, FrameBatch, LinkType, RawFrame
from netsentinel.ipc import wire
from netsentinel.ipc.wire import WireError, decode_batch, encode_batch

U64_MAX = 2**64 - 1
U32_MAX = 2**32 - 1


def make_frame(
    data: bytes = b"\x01\x02\x03",
    *,
    ts_ns: int = 1_700_000_000_123_456_789,
    wire_len: int | None = None,
    ifindex: int = 2,
    link_type: LinkType = LinkType.ETHERNET,
    direction: Direction = Direction.IN,
) -> RawFrame:
    return RawFrame(
        ts_ns=ts_ns,
        data=data,
        wire_len=len(data) if wire_len is None else wire_len,
        cap_len=len(data),
        ifindex=ifindex,
        link_type=link_type,
        direction=direction,
    )


def make_batch(*frames: RawFrame, seq: int = 1) -> FrameBatch:
    return FrameBatch(batch_seq=seq, kernel_drops=10, agent_drops=20, frames=tuple(frames))


# --- 仕様の固定(最初から通る) -------------------------------------------------


def test_struct_sizes_match_spec() -> None:
    assert wire.HEADER.size == 36
    assert wire.FRAME_HEADER.size == 24


def test_magic_reads_as_nsnt_in_hexdump() -> None:
    assert struct.pack("<I", wire.MAGIC) == b"NSNT"


# --- encode ----------------------------------------------------------------


def test_encode_empty_batch_is_header_only() -> None:
    encoded = encode_batch(make_batch())
    assert len(encoded) == 36
    assert encoded[:4] == b"NSNT"


def test_encode_length_is_header_plus_frames() -> None:
    frames = (make_frame(b"a" * 10), make_frame(b""), make_frame(b"b" * 1500))
    encoded = encode_batch(make_batch(*frames))
    assert len(encoded) == 36 + sum(24 + len(f.data) for f in frames)


def test_encode_header_fields_are_little_endian() -> None:
    batch = FrameBatch(
        batch_seq=0x0102030405060708,
        kernel_drops=3,
        agent_drops=4,
        frames=(make_frame(),),
        flags=0x0A0B,
    )
    magic, version, flags, seq, count, kdrops, adrops = wire.HEADER.unpack_from(
        encode_batch(batch)
    )
    assert (magic, version, flags) == (wire.MAGIC, wire.VERSION, 0x0A0B)
    assert (seq, count, kdrops, adrops) == (0x0102030405060708, 1, 3, 4)


def test_encode_rejects_cap_len_mismatch() -> None:
    bad = RawFrame(ts_ns=1, data=b"abc", wire_len=3, cap_len=5, ifindex=1)
    with pytest.raises(WireError):
        encode_batch(make_batch(bad))


@pytest.mark.parametrize(
    "bad",
    [
        make_frame(ts_ns=-1),  # 負数
        make_frame(ifindex=U32_MAX + 1),  # u32 超過
        make_frame(wire_len=U32_MAX + 1),
        make_frame(ts_ns=U64_MAX + 1),  # u64 超過
    ],
    ids=["negative-ts", "ifindex-overflow", "wire_len-overflow", "ts-overflow"],
)
def test_encode_rejects_out_of_range_values(bad: RawFrame) -> None:
    """範囲外の整数でも struct.error ではなく WireError に統一される。"""
    with pytest.raises(WireError):
        encode_batch(make_batch(bad))


# --- roundtrip -------------------------------------------------------------


@pytest.mark.parametrize(
    "batch",
    [
        make_batch(),
        make_batch(make_frame()),
        make_batch(make_frame(b"")),  # データ部が空
        make_batch(
            make_frame(b"\x00" * 64, direction=Direction.OUT, ifindex=1),
            make_frame(b"\xff" * 300, wire_len=9000, direction=Direction.OTHER),
            make_frame(b"\x45\x00", link_type=LinkType.RAW_IP),
        ),
        FrameBatch(
            batch_seq=U64_MAX,
            kernel_drops=U64_MAX,
            agent_drops=U64_MAX,
            frames=(make_frame(ts_ns=U64_MAX, wire_len=U32_MAX, ifindex=U32_MAX),),
            flags=0xFFFF,
        ),
    ],
    ids=["empty", "single", "empty-data", "mixed", "max-values"],
)
def test_roundtrip(batch: FrameBatch) -> None:
    assert decode_batch(encode_batch(batch)) == batch


def test_decode_accepts_memoryview() -> None:
    batch = make_batch(make_frame(b"hello"))
    assert decode_batch(memoryview(encode_batch(batch))) == batch


def test_decoded_data_is_independent_of_source_buffer() -> None:
    """受信バッファを再利用(上書き)しても、復元済みフレームが変わらないこと。"""
    buf = bytearray(encode_batch(make_batch(make_frame(b"abcdef"))))
    decoded = decode_batch(memoryview(buf))
    buf[:] = b"\x00" * len(buf)
    assert decoded.frames[0].data == b"abcdef"
    assert isinstance(decoded.frames[0].data, bytes)


def test_decoded_iface_is_empty() -> None:
    decoded = decode_batch(encode_batch(make_batch(make_frame())))
    assert decoded.frames[0].iface == ""


def test_decode_resolves_iface_through_callback() -> None:
    batch = make_batch(make_frame(ifindex=2), make_frame(ifindex=7), make_frame(ifindex=2))
    seen: list[int] = []

    def resolve(ifindex: int) -> str:
        seen.append(ifindex)
        return f"if{ifindex}"

    decoded = decode_batch(encode_batch(batch), iface_for=resolve)
    assert [f.iface for f in decoded.frames] == ["if2", "if7", "if2"]
    assert seen == [2, 7, 2]
    # iface 以外は、コールバックなしのデコードと同一
    plain = decode_batch(encode_batch(batch))
    assert [f.data for f in decoded.frames] == [f.data for f in plain.frames]


# --- decode: 不正入力は必ず WireError ------------------------------------------


def test_decode_rejects_short_header() -> None:
    with pytest.raises(WireError):
        decode_batch(b"NSNT")
    with pytest.raises(WireError):
        decode_batch(b"")


def test_decode_rejects_bad_magic() -> None:
    good = bytearray(encode_batch(make_batch(make_frame())))
    good[0:4] = b"XXXX"
    with pytest.raises(WireError):
        decode_batch(bytes(good))


def test_decode_rejects_unsupported_version() -> None:
    good = bytearray(encode_batch(make_batch(make_frame())))
    struct.pack_into("<H", good, 4, wire.VERSION + 1)
    with pytest.raises(WireError):
        decode_batch(bytes(good))


def test_decode_rejects_every_truncation() -> None:
    """どの位置で切れていても、例外は WireError に統一される(struct.error 等を漏らさない)。"""
    encoded = encode_batch(make_batch(make_frame(b"x" * 20), make_frame(b"y" * 5)))
    for cut in range(len(encoded)):
        with pytest.raises(WireError):
            decode_batch(encoded[:cut])


def test_decode_rejects_trailing_bytes() -> None:
    encoded = encode_batch(make_batch(make_frame()))
    with pytest.raises(WireError):
        decode_batch(encoded + b"\x00")


def test_decode_rejects_frame_count_larger_than_actual() -> None:
    encoded = bytearray(encode_batch(make_batch(make_frame())))
    struct.pack_into("<I", encoded, 16, 2)  # frame_count の位置: 4+2+2+8 = 16
    with pytest.raises(WireError):
        decode_batch(bytes(encoded))


def test_decode_rejects_huge_cap_len_without_allocating() -> None:
    """cap_len が巨大でも、バッファ長を超える分は読まずに WireError にする。"""
    encoded = bytearray(encode_batch(make_batch(make_frame(b"abc"))))
    # フレームヘッダ内 cap_len の位置: 36 + (8 + 4) = 48
    struct.pack_into("<I", encoded, 48, U32_MAX)
    with pytest.raises(WireError):
        decode_batch(bytes(encoded))


def test_decode_rejects_unknown_link_type() -> None:
    encoded = bytearray(encode_batch(make_batch(make_frame())))
    # link_type の位置: 36 + (8 + 4 + 4 + 4) = 56
    struct.pack_into("<H", encoded, 56, 9999)
    with pytest.raises(WireError):
        decode_batch(bytes(encoded))


def test_decode_rejects_unknown_direction() -> None:
    encoded = bytearray(encode_batch(make_batch(make_frame())))
    # direction の位置: 36 + 8 + 4 + 4 + 4 + 2 = 58
    encoded[58] = 200
    with pytest.raises(WireError):
        decode_batch(bytes(encoded))
