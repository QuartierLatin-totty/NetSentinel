"""data チャネルのワイヤ形式: FrameBatch <-> bytes。

ワイヤ形式(リトルエンディアン、パディングなし)

  バッチヘッダ (36バイト)   struct "<IHHQIQQ"
    magic         u32   固定値 MAGIC(b"NSNT")
    version       u16   固定値 VERSION
    flags         u16   予約
    batch_seq     u64   連番
    frame_count   u32   このバッチに含まれるフレーム数
    kernel_drops  u64   カーネルでの取りこぼし(累積)
    agent_drops   u64   agent での取りこぼし(累積)

  フレーム × frame_count
    フレームヘッダ (24バイト)   struct "<QIIIHBB"
      ts_ns       u64
      wire_len    u32
      cap_len     u32
      ifindex     u32
      link_type   u16   LinkType の値
      direction   u8    Direction の値
      reserved    u8    常に0
    data          cap_len バイト
"""

from __future__ import annotations

import struct
from collections.abc import Callable

from netsentinel.core.models import Direction, FrameBatch, LinkType, RawFrame

MAGIC = int.from_bytes(b"NSNT", "little")  # ヘキサダンプで "NSNT" と読める
VERSION = 1

HEADER = struct.Struct("<IHHQIQQ")
FRAME_HEADER = struct.Struct("<QIIIHBB")

# 定義ミスを import 時に検出する(仕様書の 36 / 24 バイトと一致していること)
assert HEADER.size == 36
assert FRAME_HEADER.size == 24


class WireError(ValueError):
    """不正なバイト列、または符号化できないデータ。"""


def encode_batch(batch: FrameBatch) -> bytes:
    """FrameBatch をワイヤ形式のバイト列にする。

    要件:
      - 上記のワイヤ形式どおりに出力する(frame_count は len(batch.frames))。
      - いずれかのフレームで cap_len != len(data) なら WireError を送出する。
      - batch.flags はそのままヘッダに書く。

    ヒント:
      - `Struct.pack(...)` で各ヘッダを作り、`b"".join(...)` か bytearray で連結する。
      - IntEnum は int として pack できる。
    """
    parts: list[bytes] = []
    try:
        parts.append(
            HEADER.pack(
                MAGIC,
                VERSION,
                batch.flags,
                batch.batch_seq,
                len(batch.frames),
                batch.kernel_drops,
                batch.agent_drops,
            )
        )
        for frame in batch.frames:
            # cap_len が実データ長とズレたまま送ると、受信側のパースが全部ずれる。
            # 送る前に必ず止める。
            if frame.cap_len != len(frame.data):
                raise WireError(
                    f"cap_len={frame.cap_len} != len(data)={len(frame.data)}"
                )
            parts.append(
                FRAME_HEADER.pack(
                    frame.ts_ns,
                    frame.wire_len,
                    frame.cap_len,
                    frame.ifindex,
                    frame.link_type,  # IntEnum なので int として pack できる
                    frame.direction,
                    0,  # reserved
                )
            )
            parts.append(frame.data)
    except struct.error as exc:
        # 範囲外の整数(負数、u32/u64 超過)など。呼び出し側には WireError に統一して見せる。
        raise WireError(f"cannot encode: {exc}") from exc
    return b"".join(parts)


def decode_batch(
    buf: bytes | memoryview, *, iface_for: Callable[[int], str] | None = None
) -> FrameBatch:
    """ワイヤ形式のバイト列から FrameBatch を復元する。

    要件(どれも WireError を送出する):
      - バッファがヘッダより短い。
      - magic または version が一致しない。
      - フレームヘッダ、またはフレームのデータ部が途中で切れている。
      - link_type / direction が未知の値。
      - 全フレームを読んだ後に余りのバイトがある。
    復元した RawFrame の iface は、iface_for(ifindex) が渡されればその戻り値、なければ空文字。
    (名前は IPC で運ばないので、受信側が ifindex から解決する。フレームを作り直さずに済むよう、
    デコード時に解決できる口にしてある。)

    ヒント:
      - `Struct.unpack_from(buf, offset)` と、読み進めた位置を表す offset 変数を使う。
      - struct.error をそのまま外に出さず、WireError に変換する。
      - データ部は `bytes(view[offset:offset + cap_len])` でコピーして確定させる。
        memoryview のまま保持すると、元のバッファが再利用されたときに中身が変わってしまう。
      - IntEnum への変換 `LinkType(x)` は不正な値だと ValueError を出す。
    """
    view = memoryview(buf)
    total = len(view)

    if total < HEADER.size:
        raise WireError(f"header too short: {total} < {HEADER.size}")
    magic, version, flags, batch_seq, frame_count, kernel_drops, agent_drops = (
        HEADER.unpack_from(view, 0)
    )
    if magic != MAGIC:
        raise WireError(f"bad magic: {magic:#010x}")
    if version != VERSION:
        raise WireError(f"unsupported version: {version}")

    offset = HEADER.size
    frames: list[RawFrame] = []
    # frame_count は信用しない(壊れた値でも、バッファが尽きた時点で止まる)。
    for index in range(frame_count):
        if total - offset < FRAME_HEADER.size:
            raise WireError(f"frame {index}: truncated frame header")
        ts_ns, wire_len, cap_len, ifindex, link_type, direction, _reserved = (
            FRAME_HEADER.unpack_from(view, offset)
        )
        offset += FRAME_HEADER.size

        # cap_len は外から来た値。先に残りバイト数と比較してから切り出す。
        if total - offset < cap_len:
            raise WireError(f"frame {index}: truncated data ({cap_len} bytes expected)")
        try:
            link = LinkType(link_type)
            dir_ = Direction(direction)
        except ValueError as exc:
            raise WireError(f"frame {index}: {exc}") from exc

        # bytes() でコピーして確定させる。memoryview のまま持つと、
        # 受信バッファの再利用で中身が書き換わってしまう。
        data = bytes(view[offset : offset + cap_len])
        offset += cap_len
        frames.append(
            RawFrame(
                ts_ns=ts_ns,
                data=data,
                wire_len=wire_len,
                cap_len=cap_len,
                ifindex=ifindex,
                link_type=link,
                direction=dir_,
                iface=iface_for(ifindex) if iface_for is not None else "",
            )
        )

    if offset != total:
        raise WireError(f"{total - offset} trailing bytes")

    return FrameBatch(
        batch_seq=batch_seq,
        kernel_drops=kernel_drops,
        agent_drops=agent_drops,
        frames=tuple(frames),
        flags=flags,
    )
