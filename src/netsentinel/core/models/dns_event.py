"""DnsEvent: UDP の DNS パケット 1 個を、1 回だけ読み解いた結果(統計と検知が共有する)。

DNS の解析(parse_dns)は、統計(DnsStats)と検知(DnsAnomalyDetector)の両方が必要とする。それぞれが別々に読むと、
同じパケットを 2 回解析することになるので、読むのは 1 回にして、結果をこの小さな NamedTuple で渡す(ホットパス用: 軽さ優先)。
アドレスは PacketSummary と同じ、パック済みバイト列。
"""

from __future__ import annotations

from typing import NamedTuple

DNS_OK = 0  # 読めた(is_response / rcode / qname が有効)
DNS_FRAGMENT = 1  # IP フラグメントの先頭(DNS として読み切れない): 読んでいない
DNS_UNDECODABLE = 2  # DNS として読めなかった(壊れている、切れている)


class DnsEvent(NamedTuple):
    ts_ns: int
    src: bytes
    dst: bytes
    sport: int
    dport: int
    status: int = DNS_OK
    is_response: bool = False
    rcode: int = 0
    qname: str = ""  # 先頭の質問の名前(大文字小文字はそのまま。制御文字などは parse_dns がエスケープ済み)。質問が無ければ ""
    has_question: bool = False
    truncated: bool = False  # キャプチャ(snaplen)で、DNS の本体が途中で切れていた(名前が読めなかったのは、これのせいかもしれない)
    qtype: int = 0  # 先頭の質問の種類(1=A, 28=AAAA, 16=TXT, 10=NULL …)。質問が無ければ 0
