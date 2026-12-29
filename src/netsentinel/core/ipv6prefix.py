"""監視しているインターフェースの「この LAN のグローバル IPv6 プレフィックス」を、OS から読む(読み取りだけ・root 不要)。

ISP から配られるグローバル IPv6 は、私用アドレスの範囲に入らないので、決め打ちでは「内部」と分からない。
Linux が知っている次の 2 つを使う:

  * /proc/net/if_inet6   インターフェースのアドレスとプレフィックス長(SLAAC なら /64。DHCPv6 なら /128)
  * /proc/net/ipv6_route ゲートウェイを通らない(on-link の)経路(DHCPv6 のときの /64 は、こちらに出る)

グローバルユニキャスト(2000::/3)だけを返す。ULA・リンクローカルは、もともと内部の範囲に入っている。
/48 より広いものは LAN とは考えにくいので、内部に足さず、呼ぶ側が知らせられるように別に返す。
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
MIN_PREFIXLEN = 48  # 拠点 1 つぶん。これより広い「LAN のプレフィックス」は信じない

_RTF_GATEWAY = 0x0002
_RTF_REJECT = 0x0200


@dataclass(frozen=True, slots=True)
class Prefixes:
    prefixes: tuple[str, ...] = ()  # 内部として扱うプレフィックス(CIDR)
    too_broad: tuple[str, ...] = ()  # 広すぎて使わなかったもの


def _lines(text: str | Iterable[str]) -> Iterable[str]:
    return text.splitlines() if isinstance(text, str) else text


def _network(hex_address: str, prefixlen: str) -> ipaddress.IPv6Network | None:
    """/proc の 16 進表記 → グローバルユニキャストのネットワーク。読めない・範囲外なら None。"""
    try:
        address = ipaddress.IPv6Address(bytes.fromhex(hex_address))
        net = ipaddress.IPv6Network((address, int(prefixlen, 16)), strict=False)
    except ValueError:
        return None
    return net if address in GLOBAL_UNICAST else None


def parse_if_inet6(text: str | Iterable[str], iface: str) -> list[ipaddress.IPv6Network]:
    out: list[ipaddress.IPv6Network] = []
    for line in _lines(text):
        f = line.split()  # アドレス ifindex プレフィックス長 スコープ フラグ IF名
        if len(f) < 6 or f[5] != iface or f[3] != "00":  # 00 = グローバルスコープ
            continue
        net = _network(f[0], f[2])
        if net is not None:
            out.append(net)
    return out


def parse_onlink_routes(text: str | Iterable[str], iface: str) -> list[ipaddress.IPv6Network]:
    out: list[ipaddress.IPv6Network] = []
    for line in _lines(text):
        f = line.split()  # 宛先 長さ 送信元 長さ 次ホップ metric refcnt use フラグ IF名
        if len(f) < 10 or f[9] != iface or f[4].strip("0"):  # 次ホップがある = その先は別のネットワーク
            continue
        try:
            flags = int(f[8], 16)
        except ValueError:
            continue
        if flags & (_RTF_GATEWAY | _RTF_REJECT):
            continue
        net = _network(f[0], f[1])
        if net is not None and net.prefixlen < 128:  # /128 はホスト経路(プレフィックスではない)
            out.append(net)
    return out


def read_global_prefixes(iface: str, proc_root: str | Path = "/proc") -> Prefixes:
    """iface の LAN のグローバル IPv6 プレフィックス。IPv6 が無効(ファイルが無い)なら空。読めなければ OSError。"""
    found: list[ipaddress.IPv6Network] = []
    for name, parse in (("if_inet6", parse_if_inet6), ("ipv6_route", parse_onlink_routes)):
        try:
            with open(Path(proc_root) / "net" / name, encoding="ascii", errors="replace") as fh:
                found += parse(fh, iface)  # 1 行ずつ読む(経路表が大きい機器でも、全部をためない)
        except FileNotFoundError:
            continue
    usable = ipaddress.collapse_addresses([n for n in found if n.prefixlen >= MIN_PREFIXLEN])
    return Prefixes(tuple(str(n) for n in usable), tuple(sorted({str(n) for n in found if n.prefixlen < MIN_PREFIXLEN})))
