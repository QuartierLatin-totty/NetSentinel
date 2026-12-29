"""監視しているインターフェースのグローバル IPv6 プレフィックスを追いかけて、「内部」の範囲に足す([detect] home_ipv6)。

  * "auto"  : home_nets が空なら足す。書いてあるなら足さず、入っていないプレフィックスを警告する(書いた範囲を勝手に広げない)。
  * "always": home_nets を書いていても足す。
  * "off"   : 読まない。

ISP がプレフィックスを変えることがあるので、ときどき読み直す。前のプレフィックスは、その起動の間は残す
(切り替わりの間の通信と、記録済みのアラートのため)。数には上限があり、長く見ていないものから捨てる。
録画の再生には使わない(録画した LAN は、この機器の LAN ではない)。
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable, Sequence

from netsentinel.core.ipv6prefix import MIN_PREFIXLEN, Prefixes, read_global_prefixes

log = logging.getLogger(__name__)

MAX_PREFIXES = 32
INTERVAL_S = 60.0


class LocalPrefixWatcher:
    def __init__(self, iface: str, mode: str, home_nets: Sequence[str], apply: Callable[[tuple[str, ...]], None], *,
                 reader: Callable[[str], Prefixes] | None = None, interval_s: float = INTERVAL_S) -> None:
        self._iface, self._apply, self._reader, self._interval = iface, apply, reader, interval_s
        self._off = mode == "off" or not iface
        self._add = mode == "always" or not home_nets
        nets = [ipaddress.ip_network(n, strict=False) for n in home_nets]
        self._home6 = [n for n in nets if n.version == 6]
        self._next = float("-inf")
        self._known: dict[str, None] = {}  # 見たプレフィックス(最後に見た順)
        self._applied: frozenset[str] = frozenset()
        self._warned: set[str] = set()

    def refresh(self, now_s: float) -> None:
        """間隔がたっていれば読み直す。失敗しても例外は出さない(取り込みは続ける)。"""
        if self._off or now_s < self._next:
            return
        self._next = now_s + self._interval
        try:
            found = (self._reader or read_global_prefixes)(self._iface)
        except OSError as exc:
            if "read" not in self._warned:
                self._warned.add("read")
                log.warning("IPv6 のプレフィックスを読めません(%s)。グローバル IPv6 の内部端末は、[detect] home_nets に書いてください", exc)
            return
        for net in found.too_broad:
            if net not in self._warned:
                self._warned.add(net)
                log.warning("%s の IPv6 プレフィックス %s は広すぎる(/%d より広い)ので、内部にしません。内部なら [detect] home_nets に書いてください",
                            self._iface, net, MIN_PREFIXLEN)
        if self._add:
            self._update(found.prefixes)
        else:
            self._report_uncovered(found.prefixes)

    def _update(self, prefixes: tuple[str, ...]) -> None:
        for p in prefixes:
            self._known.pop(p, None)
            self._known[p] = None
        while len(self._known) > MAX_PREFIXES:
            del self._known[next(iter(self._known))]
        now = frozenset(self._known)
        if now == self._applied:
            return
        added = sorted(now - self._applied)
        self._applied = now
        self._apply(tuple(self._known))
        if added:
            log.info("グローバル IPv6 のプレフィックスを内部として扱います: %s(%s から自動検出)", ", ".join(added), self._iface)

    def _report_uncovered(self, prefixes: tuple[str, ...]) -> None:
        missing = [p for p in prefixes
                   if p not in self._warned and not any(ipaddress.IPv6Network(p).subnet_of(n) for n in self._home6)]
        if not missing:
            return
        self._warned.update(missing)
        log.warning("%s の IPv6 プレフィックス %s が [detect] home_nets に入っていません。このプレフィックスの端末は外部とみなします。"
                    "内部なら home_nets に足すか、home_ipv6 = \"always\" にしてください", self._iface, ", ".join(missing))
