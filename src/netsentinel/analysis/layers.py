"""dissect() が返す、層ごとの詳細。UI のパケット詳細表示(ヘッダの全フィールド、ハイライト用のバイト範囲)向け。

どの層にも offset(フレーム先頭からの位置)と length(その層のバイト数、キャプチャで切れていれば見えている分)がある。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from netsentinel.core.models import PacketSummary, RawFrame


@dataclass(frozen=True, slots=True)
class EthernetLayer:
    offset: int
    length: int
    dst: bytes
    src: bytes
    ethertype: int  # VLAN タグがある場合は、一番外側のタグの TPID(0x8100 など)
    name: str = "Ethernet"


@dataclass(frozen=True, slots=True)
class VlanLayer:
    offset: int
    length: int
    tpid: int  # このタグ自身の識別子(0x8100 / 0x88A8 / 0x9100)
    pcp: int  # 優先度 0〜7
    dei: int
    vid: int
    ethertype: int  # 次に続くもの
    name: str = "802.1Q VLAN"


@dataclass(frozen=True, slots=True)
class ArpLayer:
    offset: int
    length: int
    op: int
    sender_mac: bytes
    sender_ip: bytes
    target_mac: bytes
    target_ip: bytes
    name: str = "ARP"


@dataclass(frozen=True, slots=True)
class Ipv4Layer:
    offset: int
    length: int
    version: int
    ihl: int  # バイト数(ヘッダ長フィールド × 4)
    dscp: int
    ecn: int
    total_length: int
    identification: int
    dont_fragment: bool
    more_fragments: bool
    fragment_offset: int  # バイト
    ttl: int
    protocol: int
    checksum: int
    checksum_ok: bool | None  # None = 検証できない(ヘッダが切れている)。送信パケットは、NIC オフロードで 0 になりうる
    src: bytes
    dst: bytes
    options: bytes
    name: str = "IPv4"


@dataclass(frozen=True, slots=True)
class Ipv6Layer:
    offset: int
    length: int
    traffic_class: int
    flow_label: int
    payload_length: int
    next_header: int
    hop_limit: int
    src: bytes
    dst: bytes
    name: str = "IPv6"


@dataclass(frozen=True, slots=True)
class Ipv6ExtLayer:
    offset: int
    length: int
    header_type: int  # 0=Hop-by-Hop 43=Routing 44=Fragment 51=AH 60=Destination Options …
    next_header: int
    fragment_offset: int = 0  # Fragment ヘッダのみ(バイト)
    more_fragments: bool = False
    identification: int = 0
    name: str = "IPv6 拡張ヘッダ"


@dataclass(frozen=True, slots=True)
class TcpOption:
    kind: int
    name: str
    data: bytes
    value: int | tuple[int, ...] | tuple[tuple[int, int], ...] | None = None  # MSS, ウィンドウスケール, (TSval, TSecr), SACK ブロック


@dataclass(frozen=True, slots=True)
class TcpLayer:
    offset: int
    length: int
    sport: int
    dport: int
    seq: int
    ack: int
    data_offset: int  # バイト数
    flags: int
    window: int
    checksum: int
    checksum_ok: bool | None
    urgent: int
    options: tuple[TcpOption, ...]
    name: str = "TCP"


@dataclass(frozen=True, slots=True)
class UdpLayer:
    offset: int
    length: int
    sport: int
    dport: int
    udp_length: int
    checksum: int
    checksum_ok: bool | None  # IPv4 で checksum=0 は「使わない」ので None
    name: str = "UDP"


@dataclass(frozen=True, slots=True)
class IcmpLayer:
    offset: int
    length: int
    version: int  # 4 = ICMP、6 = ICMPv6
    type: int
    code: int
    checksum: int
    checksum_ok: bool | None
    rest: bytes  # ヘッダの後半 4 バイト(echo なら identifier と sequence)
    name: str = "ICMP"


@dataclass(frozen=True, slots=True)
class SctpLayer:
    offset: int
    length: int
    sport: int
    dport: int
    verification_tag: int
    checksum: int
    name: str = "SCTP"


Layer = (EthernetLayer | VlanLayer | ArpLayer | Ipv4Layer | Ipv6Layer | Ipv6ExtLayer | TcpLayer | UdpLayer
         | IcmpLayer | SctpLayer)


@dataclass(frozen=True, slots=True)
class Payload:
    offset: int
    declared_length: int  # IP ヘッダから求めた、元のペイロード長
    data: bytes  # キャプチャで見えている分(Ethernet のパディングは含まない)

    @property
    def truncated(self) -> bool:
        return len(self.data) < self.declared_length


@dataclass(frozen=True, slots=True)
class Packet:
    frame: RawFrame
    layers: tuple[Layer, ...]
    payload: Payload | None
    issues: tuple[str, ...]
    summary: PacketSummary
    flags: int = field(default=0)

    def layer(self, cls: type) -> Layer | None:
        """指定した型の最初の層(なければ None)。例: packet.layer(TcpLayer)"""
        for layer in self.layers:
            if isinstance(layer, cls):
                return layer
        return None

    def ranges(self) -> list[tuple[str, int, int]]:
        """(層の名前, offset, length) の一覧。hexdump のハイライトなどに使う(ペイロードを含む)。"""
        out = [(layer.name, layer.offset, layer.length) for layer in self.layers]
        if self.payload is not None and self.payload.data:
            out.append(("ペイロード", self.payload.offset, len(self.payload.data)))
        return out
