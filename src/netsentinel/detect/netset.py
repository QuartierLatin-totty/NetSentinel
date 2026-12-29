"""IP アドレスの集合(単体のアドレスと CIDR の混在)。許可リスト・自宅ネットワーク・悪性 IP の一覧に使う。

  * 単体のアドレス(/32・/128)は set、ネットワークは「重ならないように併合した範囲」+ 二分探索で調べる(どちらも O(log n))。
  * 検索はパック済みのバイト列(PacketSummary / FlowRecord の形)で行う。ipaddress オブジェクトは作らない。
  * IPv4 射影アドレス(::ffff:a.b.c.d)は IPv4 として扱う(同じ相手を 2 つの形で逃さない)。
  * 件数の上限を持つ(巨大・悪意あるファイルでメモリを使い切らない)。
スレッド安全ではないが、構築後は読むだけなので共有してよい(`freeze()` を呼んでおく)。
"""

from __future__ import annotations

import ipaddress
from bisect import bisect_right

_V4_MAPPED_PREFIX = b"\x00" * 10 + b"\xff\xff"


def _merge(ranges: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    ranges.sort()
    starts: list[int] = []
    ends: list[int] = []
    for lo, hi in ranges:
        if ends and lo <= ends[-1] + 1:
            if hi > ends[-1]:
                ends[-1] = hi
        else:
            starts.append(lo)
            ends.append(hi)
    return starts, ends


class IpSet:
    def __init__(self, *, max_entries: int = 5_000_000) -> None:
        if max_entries < 1:
            raise ValueError("max_entries は 1 以上")
        self._max = max_entries
        self._exact: tuple[set[int], set[int]] = (set(), set())  # (IPv4, IPv6)
        self._pending: tuple[list[tuple[int, int]], list[tuple[int, int]]] = ([], [])
        self._starts: tuple[list[int], list[int]] = ([], [])
        self._ends: tuple[list[int], list[int]] = ([], [])
        self._dirty = False
        self.count = 0  # 追加した項目の数(重複を含む)

    def add_network(self, net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> None:
        if self.count >= self._max:
            raise ValueError(f"項目が多すぎます(上限 {self._max})")
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
            net = ipaddress.ip_network((net.network_address.ipv4_mapped, net.prefixlen - 96))
        fam = 0 if net.version == 4 else 1
        lo, hi = int(net.network_address), int(net.broadcast_address)
        if lo == hi:
            self._exact[fam].add(lo)
        else:
            self._pending[fam].append((lo, hi))
            self._dirty = True
        self.count += 1

    def add_text(self, text: str) -> None:
        """"1.2.3.4" / "10.0.0.0/8" / "2001:db8::/32"。読めなければ ValueError。ホスト部が立っている CIDR(1.2.3.4/24)は、そのネットワークとして扱う。"""
        self.add_network(ipaddress.ip_network(text.strip(), strict=False))

    def freeze(self) -> None:
        if self._dirty:
            for fam in (0, 1):
                self._starts[fam][:], self._ends[fam][:] = _merge(self._pending[fam]) if self._pending[fam] else ([], [])
            self._dirty = False

    def __contains__(self, packed: object) -> bool:
        if not isinstance(packed, (bytes, bytearray)):
            return False
        n = len(packed)
        if n == 16 and bytes(packed[:12]) == _V4_MAPPED_PREFIX:
            packed, n = bytes(packed[12:]), 4
        if n == 4:
            fam = 0
        elif n == 16:
            fam = 1
        else:
            return False
        v = int.from_bytes(packed, "big")
        if v in self._exact[fam]:
            return True
        if self._dirty:
            self.freeze()
        starts = self._starts[fam]
        if not starts:
            return False
        i = bisect_right(starts, v) - 1
        return i >= 0 and v <= self._ends[fam][i]

    def __len__(self) -> int:
        return self.count


PRIVATE_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10",
                    "fc00::/7", "fe80::/10", "::1/128")


def parse_set(items: tuple[str, ...] | list[str]) -> IpSet:
    s = IpSet()
    for item in items:
        s.add_text(item)
    s.freeze()
    return s


class HomeNets:
    """「内部」の範囲。設定の範囲に、動いている間に分かったプレフィックス(この LAN のグローバル IPv6)を足せる。

    差し替えは参照 1 つの代入なので、読む側のスレッド(API など)に排他は要らない。
    """

    def __init__(self, base: tuple[str, ...] | list[str]) -> None:
        self._base = tuple(base)
        self._current = parse_set(self._base)

    def set_local(self, networks: tuple[str, ...] | list[str]) -> None:
        """足す分を丸ごと入れ替える(空なら、設定の範囲だけに戻る)。"""
        self._current = parse_set(self._base + tuple(networks))

    def __contains__(self, packed: object) -> bool:
        return packed in self._current


def ip_text(packed: bytes) -> str:
    """パック済みのアドレスを文字列に(IPv4 射影は IPv4 で)。読めなければ ""。"""
    if len(packed) in (4, 16):
        ip = ipaddress.ip_address(bytes(packed))
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ip)
    return ""
