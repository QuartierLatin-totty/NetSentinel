"""フィルタ式 → 「一致するパケット名の集合」の期待値表。

pktbuilder.CORPUS の各パケットの属性(family / l4 / ポート / アドレス)から、人間が読んで書き下した。
コンパイラの出力から逆算していない。単体テスト(VM)と統合テスト(カーネル)の両方がこれを使う。
"""

from __future__ import annotations

from pktbuilder import CORPUS

ALL = {p.name for p in CORPUS}
IP_NAMES = {p.name for p in CORPUS if p.family is not None}

TCP = {"tcp4_443", "tcp4_443_rev", "tcp4_opts", "tcp6_443"}
# udp4_frag_later は「プロトコル番号が UDP」なので udp には一致する(ポートは持たない)
UDP = {"udp4_dns_q", "udp4_dns_r", "udp4_frag_later", "udp4_frag_first", "udp6_dns"}
V4 = {"tcp4_443", "tcp4_443_rev", "udp4_dns_q", "udp4_dns_r", "icmp4", "tcp4_opts",
      "udp4_frag_later", "udp4_frag_first"}
V6 = {"tcp6_443", "udp6_dns", "icmp6", "v6_ext_hdr"}
# 非先頭フラグメント(udp4_frag_later)にはポートがないので port 53 に一致しない
PORT53 = {"udp4_dns_q", "udp4_dns_r", "udp4_frag_first", "udp6_dns"}
PORT443 = {"tcp4_443", "tcp4_443_rev", "tcp6_443"}
# IPv6 拡張ヘッダ経由(v6_ext_hdr)は、tcpdump と同じく tcp / port の対象外

CASES: dict[str, set[str]] = {
    "": ALL,
    "ip": V4,
    "ip6": V6,
    "arp": {"arp"},
    "tcp": TCP,
    "udp": UDP,
    "icmp": {"icmp4"},
    "icmp6": {"icmp6"},
    "port 443": PORT443,
    "dst port 443": {"tcp4_443", "tcp6_443"},
    "src port 443": {"tcp4_443_rev"},
    "port 53": PORT53,
    "port 8080": {"tcp4_opts"},  # IP オプション付き(IHL=6)でも L4 を正しく指せること
    "port 9999": set(),
    "tcp port 443": PORT443,
    "udp port 53": PORT53,
    "host 8.8.8.8": {"udp4_dns_q", "udp4_dns_r", "udp4_frag_later", "udp4_frag_first"},
    "src host 8.8.8.8": {"udp4_dns_r"},
    "dst host 8.8.8.8": {"udp4_dns_q", "udp4_frag_later", "udp4_frag_first"},
    "host 2001:db8::1": {"tcp6_443", "udp6_dns", "icmp6", "v6_ext_hdr"},
    "dst host 2001:db8::2": {"tcp6_443", "icmp6", "v6_ext_hdr"},
    "host 2001:4860:4860::8888": {"udp6_dns"},
    "not tcp": ALL - TCP,
    "not (tcp or udp)": ALL - TCP - UDP,
    "ip and not port 53": V4 - PORT53,
    # 優先順位: and が or より強い → tcp or (udp and port 53)。tcpdump の解釈 ((tcp or udp) and port 53) とは異なる
    "tcp or udp and port 53": TCP | PORT53,
    "(tcp or udp) and port 53": PORT53,
    "not arp and not ip6 and not ip": {"lldp"},
    "host 10.0.0.2 and tcp": {"tcp4_443", "tcp4_443_rev", "tcp4_opts"},
    "src host 10.0.0.1 and dst port 53": {"udp4_dns_q", "udp4_frag_first"},
    "TCP   PORT 443": PORT443,  # 大文字小文字・余分な空白
    "(tcp)or(udp)": TCP | UDP,  # 括弧は空白なしでも区切れる
}
