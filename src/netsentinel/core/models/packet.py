"""解析済みパケットの共通データモデル(Packet Analysis Layer → Flow / Statistics / Detection へ渡す形)。

PacketSummary はホットパス用: 1 パケットにつき 1 個作るので、軽さを最優先にしている。
  * dataclass(frozen=True) は属性ごとに object.__setattr__ を呼ぶため遅い。NamedTuple は生成が数倍速く、
    イミュータブルで、メモリも小さい。
  * アドレスは「パック済みバイト列」(IPv4=4B, IPv6=16B)。ipaddress オブジェクトは作らない
    (フローのキーにそのまま使え、表示が必要な時だけ src_ip / dst_ip で文字列にする)。
  * 「その層がない・読めなかった」フィールドは 0 / b"" / -1(vlan)。有無は ip_version / proto / flags で判断する。
詳細な層構造(ヘッダの全フィールド、TCP オプションなど)は analysis.dissect が、必要な 1 パケットだけ作る。
"""

from __future__ import annotations

import ipaddress
from typing import NamedTuple

from netsentinel.core.models.raw_frame import Direction

# ---- flags(解析中に気づいた事実のビットマスク)----
F_TRUNCATED = 1  # キャプチャ(snaplen)が、読みたいヘッダの途中で切れていた
F_MALFORMED = 2  # ヘッダの値が矛盾している(長さが不正、バージョン違い、拡張ヘッダの数が多すぎる など)
F_FRAGMENT = 4  # IP フラグメント(先頭を含む。IPv6 の「分割されていない」atomic fragment は含まない)
F_LATER_FRAGMENT = 8  # 先頭でないフラグメント(L4 ヘッダを持たないので、ポートなどは 0)
F_UNKNOWN_L3 = 16  # IPv4 / IPv6 / ARP のどれでもない(LLDP, STP, 独自プロトコルなど)
F_LEN_FROM_WIRE = 32  # IP の長さフィールドが 0(TSO/ジャンボなど)のため、payload_len をフレーム長から求めた
F_INTERNAL_ERROR = 64  # 解析器自身の不具合で例外になった(本来は起きない。起きたら必ず報告すべき不具合)

# ---- TCP フラグ(tcp_flags のビット)----
TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK, TCP_URG, TCP_ECE, TCP_CWR = 1, 2, 4, 8, 16, 32, 64, 128

# ---- IP プロトコル番号(よく使うもの)----
PROTO_ICMP, PROTO_TCP, PROTO_UDP, PROTO_ICMPV6, PROTO_SCTP = 1, 6, 17, 58, 132

ETHERTYPE_IPV4, ETHERTYPE_ARP, ETHERTYPE_IPV6 = 0x0800, 0x0806, 0x86DD


class PacketSummary(NamedTuple):
    """1 パケットの要約。フィールドの意味は下のコメントを参照(この順序は変更しない: 位置引数で作るため)。"""

    ts_ns: int
    direction: Direction
    ifindex: int
    wire_len: int  # 実際にネットワーク上を流れたフレーム長(統計のバイト数はこれを使う)
    cap_len: int  # キャプチャできた長さ
    eth_src: bytes = b""  # 6 バイト(RAW_IP では b"")
    eth_dst: bytes = b""
    vlan: int = -1  # 一番外側の VLAN ID。タグなしは -1
    ethertype: int = 0  # 0x0800 / 0x86DD / 0x0806 / その他。RAW_IP では IP バージョンから補う。802.3 長さ形式は 0
    ip_version: int = 0  # 4 / 6 / 0(IP でない)
    src: bytes = b""  # IPv4=4B, IPv6=16B。ARP では送信者のプロトコルアドレス
    dst: bytes = b""  # ARP では対象のプロトコルアドレス
    proto: int = 0  # IP プロトコル番号(IPv6 は拡張ヘッダをたどった最後の next header)
    ttl: int = 0  # TTL / Hop Limit
    sport: int = 0  # TCP / UDP / SCTP のみ(ほかは 0)
    dport: int = 0
    tcp_flags: int = 0  # TCP_* のビット
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_window: int = 0
    payload_off: int = 0  # L4 ペイロードが始まる、フレーム内の位置。0 = L4 を解析していない
    payload_len: int = 0  # L4 ペイロードの長さ(IP の長さから求める。snaplen で切れていても元の長さ)
    icmp_type: int = 0
    icmp_code: int = 0
    arp_op: int = 0  # 1=request, 2=reply
    frag_offset: int = 0  # フラグメントのバイトオフセット(先頭・非分割は 0)
    flags: int = 0  # F_* のビット

    # ---- 便利なアクセサ(ホットパスでは使わず、表示や判定の可読性のために)----
    @property
    def src_ip(self) -> str:
        return _ip_text(self.src)

    @property
    def dst_ip(self) -> str:
        return _ip_text(self.dst)

    @property
    def is_ip(self) -> bool:
        return self.ip_version != 0

    @property
    def has_ports(self) -> bool:
        """sport / dport が実際に読めた値か(先頭でないフラグメントや、ヘッダが切れたものでは False)。"""
        return (self.proto in (PROTO_TCP, PROTO_UDP, PROTO_SCTP) and self.payload_off != 0
                and not self.flags & F_LATER_FRAGMENT)

    @property
    def is_fragment(self) -> bool:
        return bool(self.flags & F_FRAGMENT)

    @property
    def is_anomalous(self) -> bool:
        """切れ・不正・内部エラーのいずれか(正常な通信の統計から外すかを判断する材料)。"""
        return bool(self.flags & (F_TRUNCATED | F_MALFORMED | F_INTERNAL_ERROR))


def _ip_text(packed: bytes) -> str:
    if len(packed) in (4, 16):
        return str(ipaddress.ip_address(packed))
    return ""
