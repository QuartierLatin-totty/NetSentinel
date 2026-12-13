"""Capture → Core 間で受け渡す、生フレームの共通データモデル。

ここには「データの形」だけを置く。バイト列への変換(ワイヤ形式)は ipc/wire.py の責任。
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class LinkType(IntEnum):
    """リンク層の種類。値は pcap の LINKTYPE 番号に合わせてある(pcapファイル読込で使い回せる)。"""

    ETHERNET = 1  # LINKTYPE_ETHERNET: 14バイトのEthernetヘッダから始まる
    RAW_IP = 101  # LINKTYPE_RAW: いきなりIPヘッダ(WireGuardなどのL2ヘッダなしIF)


class Direction(IntEnum):
    """自分のPCから見た通信方向。AF_PACKET の pkttype から agent が変換する。"""

    IN = 0  # 自分宛て(受信)
    OUT = 1  # 自分が送信
    OTHER = 2  # それ以外(ブロードキャスト、他宛てなど)


@dataclass(frozen=True, slots=True)
class RawFrame:
    """キャプチャした1フレーム。解析前の生バイト列とメタ情報だけを持つ。

    data は snaplen で切り詰められていることがある(cap_len <= wire_len)。
    wire_len は元のサイズのまま保持する。
    iface(名前)は IPC では運ばず、core側で ifindex から解決して埋める。
    """

    ts_ns: int  # キャプチャ時刻(UNIXエポックからのナノ秒)
    data: bytes
    wire_len: int  # 実際にネットワーク上を流れたサイズ
    cap_len: int  # data に入っているサイズ(== len(data))
    ifindex: int
    link_type: LinkType = LinkType.ETHERNET
    direction: Direction = Direction.OTHER
    iface: str = ""


@dataclass(frozen=True, slots=True)
class FrameBatch:
    """agent → core へ1回の送信で運ぶフレームの束。

    kernel_drops / agent_drops は「起動からの累積」で、取りこぼし監視に使う。
    batch_seq は1ずつ増える連番で、飛びを見ればバッチの欠落を検知できる。
    """

    batch_seq: int
    kernel_drops: int
    agent_drops: int
    frames: tuple[RawFrame, ...] = ()
    flags: int = 0  # 将来用の予約(現在は常に0)
