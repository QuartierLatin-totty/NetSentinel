"""フロー(1 つの通信の流れ)の、終了した/途中経過の記録。API・DB・UI が使う共通の形。

フローとは「同じ 5-tuple(+VLAN)のパケットの、時間的にまとまった集まり」。方向は 2 つあり、
  * client(initiator): 最初に通信を始めたと推定される側
  * server(responder): その相手
で数える。TCP では SYN を送った側が client。SYN を見ていない(途中から観測した)場合は推定なので `midstream=True` が付く。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class TcpState(IntEnum):
    """観測から推定した TCP の状態(OS の状態機械そのものではない。パケットを見ただけで分かる範囲)。"""

    NONE = 0  # TCP ではない
    SYN_SENT = 1  # client の SYN だけを見た(応答なし、または応答がまだ)
    SYN_RECEIVED = 2  # server の SYN/ACK まで見た(最後の ACK はまだ)
    ESTABLISHED = 3  # 3-way ハンドシェイク完了、または途中から観測
    FIN_WAIT = 4  # 片方向の FIN だけを見た
    CLOSED = 5  # 両方向の FIN を見た
    RESET = 6  # RST を見た


class EndReason(IntEnum):
    """フローの記録を出力した理由。"""

    CLOSED = 1  # 両方向の FIN の後、余韻(linger)が過ぎた
    RESET = 2  # RST の後、余韻が過ぎた
    IDLE_TIMEOUT = 3  # 一定時間パケットが無かった
    ACTIVE_TIMEOUT = 4  # 長く続いているので、区切って出力した(フローは続く。segment が増える)
    EVICTED = 5  # テーブルが満杯で、追い出された
    RESTART = 6  # 同じ 5-tuple で新しい接続(SYN)が始まった(ポートの再利用)
    SHUTDOWN = 7  # 終了処理で、残っていたものを出力した


@dataclass(frozen=True, slots=True)
class FlowRecord:
    flow_id: int  # テーブルが振る連番(同じフローの segment は同じ id)
    segment: int  # ACTIVE_TIMEOUT で区切るたびに 1 ずつ増える(0 始まり)
    ip_version: int
    proto: int
    vlan: int  # -1: タグなし
    client_addr: bytes  # packed(IPv4 は 4、IPv6 は 16 バイト)
    client_port: int  # ポートの無いプロトコルでは 0
    server_addr: bytes
    server_port: int
    start_ns: int  # この segment で最初に見たパケットの時刻
    end_ns: int  # この segment で最後に見たパケットの時刻
    c2s_packets: int
    c2s_bytes: int  # wire_len の合計(Ethernet ヘッダを含む)
    c2s_payload: int  # L4 ペイロードのバイト数の合計(IP の長さフィールドから。snaplen に依らない)
    s2c_packets: int
    s2c_bytes: int
    s2c_payload: int
    c2s_tcp_flags: int  # その方向で見た TCP フラグの OR
    s2c_tcp_flags: int
    syn_count: int  # SYN(ACK なし)の数。ポートスキャン・SYN flood の検知に使う
    fin_count: int
    rst_count: int
    anomalous_packets: int  # F_TRUNCATED / F_MALFORMED / F_FRAGMENT のいずれかが付いたパケットの数
    tcp_state: TcpState
    midstream: bool  # TCP の開始(SYN)を見ていない。client/server は推定
    answered: bool  # server 側からのパケットを 1 つでも見た
    end_reason: EndReason | None  # None: まだ続いている(snapshot)

    @property
    def packets(self) -> int:
        return self.c2s_packets + self.s2c_packets

    @property
    def bytes(self) -> int:
        return self.c2s_bytes + self.s2c_bytes

    @property
    def payload(self) -> int:
        return self.c2s_payload + self.s2c_payload

    @property
    def duration_s(self) -> float:
        return (self.end_ns - self.start_ns) / 1e9

    @property
    def client_ip(self) -> str:
        return str(ipaddress.ip_address(self.client_addr))

    @property
    def server_ip(self) -> str:
        return str(ipaddress.ip_address(self.server_addr))

    def to_dict(self) -> dict[str, Any]:
        """JSON にできる辞書(アドレスは文字列、列挙型は名前)。API / JSON Lines 用。"""
        return {
            "flow_id": self.flow_id, "segment": self.segment, "ip_version": self.ip_version, "proto": self.proto,
            "vlan": self.vlan, "client": self.client_ip, "client_port": self.client_port,
            "server": self.server_ip, "server_port": self.server_port, "start_ns": self.start_ns, "end_ns": self.end_ns,
            "c2s_packets": self.c2s_packets, "c2s_bytes": self.c2s_bytes, "c2s_payload": self.c2s_payload,
            "s2c_packets": self.s2c_packets, "s2c_bytes": self.s2c_bytes, "s2c_payload": self.s2c_payload,
            "c2s_tcp_flags": self.c2s_tcp_flags, "s2c_tcp_flags": self.s2c_tcp_flags,
            "syn_count": self.syn_count, "fin_count": self.fin_count, "rst_count": self.rst_count,
            "anomalous_packets": self.anomalous_packets, "tcp_state": self.tcp_state.name,
            "midstream": self.midstream, "answered": self.answered,
            "end_reason": self.end_reason.name if self.end_reason is not None else None,
        }
