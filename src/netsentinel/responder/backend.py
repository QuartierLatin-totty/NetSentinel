"""ファイアウォールの操作(nftables)。この機器の中の、専用テーブル `inet netsentinel` だけを触る。

* 他のテーブル・ルールには触らない(利用者の既存のファイアウォールを壊さない)。
* 遮断は「タイムアウトつきの set の要素」。期限は **カーネルが** 数える(responder が止まっても、期限が来れば自動で解除される)。
* nft は、絶対パス・引数の配列・シェル無しで呼ぶ(文字列の組み立てで注入されない)。要素のアドレスは、ここでも ipaddress で検査する。
* 実際の nft を呼ぶ部分(runner)は差し替えられる。FakeBackend は、同じ契約を満たす偽物(特権なしのテスト用)。
"""

from __future__ import annotations

import ipaddress
import json
import logging
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

from netsentinel.core.models.response import DIRECTIONS

log = logging.getLogger("netsentinel.responder")

TABLE = "netsentinel"
FAMILY = "inet"
NFT_TIMEOUT_S = 5.0
Runner = Callable[[Sequence[str], str | None], tuple[int, str, str]]
"""(引数, 標準入力) → (終了コード, 標準出力, 標準エラー)。"""


class BackendError(Exception):
    """ファイアウォールの操作に失敗した(nft が無い・権限が無い・カーネルが拒否した、など)。"""


@dataclass(frozen=True, slots=True)
class Entry:
    direction: str
    addr: str
    expires_in_s: int


class FirewallBackend(Protocol):
    def ensure_ready(self) -> None: ...

    def add(self, direction: str, addr: str, ttl_s: int) -> bool:
        """遮断を入れる(すでにあれば期限を入れ直す)。入れ直しなら True。"""
        ...

    def remove(self, direction: str, addr: str) -> bool: ...

    def list(self) -> list[Entry]: ...

    def flush(self) -> int: ...

    def close(self) -> None: ...


def _check(direction: str, addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if direction not in DIRECTIONS:
        raise ValueError(f"direction が不正です: {direction!r}")
    if not isinstance(addr, str) or "/" in addr or "%" in addr:
        raise ValueError(f"単一の IP アドレスではありません: {addr!r}")
    return ipaddress.ip_address(addr)


class FakeBackend:
    """メモリ上の偽物。期限の扱いも本物と同じ(clock が進むと消える)。"""

    def __init__(self, clock: Callable[[], float] = time.monotonic, *, fail: str = "") -> None:
        self._clock = clock
        self._items: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self.fail = fail  # 空でなければ、操作がこのメッセージで失敗する(失敗のテスト用)
        self.ready_calls = 0
        self.calls: list[tuple[str, ...]] = []

    def _maybe_fail(self) -> None:
        if self.fail:
            raise BackendError(self.fail)

    def _expire(self) -> None:
        now = self._clock()
        for k in [k for k, exp in self._items.items() if exp <= now]:
            del self._items[k]

    def ensure_ready(self) -> None:
        self._maybe_fail()
        self.ready_calls += 1

    def add(self, direction: str, addr: str, ttl_s: int) -> bool:
        ip = _check(direction, addr)
        if ttl_s < 1:
            raise ValueError("ttl_s は 1 以上")
        self._maybe_fail()
        with self._lock:
            self._expire()
            key = (direction, str(ip))
            replaced = key in self._items
            self._items[key] = self._clock() + ttl_s
            self.calls.append(("add", direction, str(ip), str(ttl_s)))
            return replaced

    def remove(self, direction: str, addr: str) -> bool:
        ip = _check(direction, addr)
        self._maybe_fail()
        with self._lock:
            self._expire()
            self.calls.append(("remove", direction, str(ip)))
            return self._items.pop((direction, str(ip)), None) is not None

    def list(self) -> list[Entry]:
        self._maybe_fail()
        with self._lock:
            self._expire()
            now = self._clock()
            return sorted((Entry(d, a, max(int(exp - now), 0)) for (d, a), exp in self._items.items()), key=lambda e: (e.direction, e.addr))

    def flush(self) -> int:
        self._maybe_fail()
        with self._lock:
            self._expire()
            n = len(self._items)
            self._items.clear()
            self.calls.append(("flush",))
            return n

    def close(self) -> None:
        pass


def subprocess_runner(nft_path: str) -> Runner:
    def run(args: Sequence[str], stdin: str | None) -> tuple[int, str, str]:
        try:
            p = subprocess.run([nft_path, *args], input=stdin, capture_output=True, text=True, timeout=NFT_TIMEOUT_S, check=False,  # noqa: S603
                               env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
        except FileNotFoundError as exc:
            raise BackendError(f"nft が見つかりません: {nft_path}") from exc
        except PermissionError as exc:
            raise BackendError(f"nft を実行できません: {nft_path}") from exc
        except subprocess.TimeoutExpired as exc:
            raise BackendError(f"nft が {NFT_TIMEOUT_S:g} 秒以内に終わりませんでした") from exc
        except OSError as exc:
            raise BackendError(f"nft を起動できません: {exc.strerror or exc}") from exc
        return p.returncode, p.stdout, p.stderr
    return run


def _set_name(direction: str, version: int) -> str:
    return f"block_{direction}{version}"


_SETS = tuple(_set_name(d, v) for d in DIRECTIONS for v in (4, 6))  # block_in4, block_in6, block_out4, block_out6
_RULES = (("input", "ip saddr", "block_in4"), ("input", "ip6 saddr", "block_in6"),
          ("output", "ip daddr", "block_out4"), ("output", "ip6 daddr", "block_out6"))


def _setup_script() -> str:
    lines = [f"add table {FAMILY} {TABLE}"]
    for name in _SETS:
        lines.append(f"add set {FAMILY} {TABLE} {name} {{ type {'ipv4_addr' if name.endswith('4') else 'ipv6_addr'}; flags timeout; }}")
    lines.append(f"add chain {FAMILY} {TABLE} input {{ type filter hook input priority -10; policy accept; }}")
    lines.append(f"add chain {FAMILY} {TABLE} output {{ type filter hook output priority -10; policy accept; }}")
    for chain, match, name in _RULES:
        lines.append(f"add rule {FAMILY} {TABLE} {chain} {match} @{name} counter drop")
    return "\n".join(lines) + "\n"


class NftBackend:
    """nftables。テーブル inet netsentinel(set 4 つ + input / output チェーン、優先度 -10、既定は accept)。"""

    def __init__(self, runner: Runner | None = None, *, nft_path: str = "/usr/sbin/nft", remove_table_on_close: bool = False) -> None:
        self._run = runner or subprocess_runner(nft_path)
        self._remove_on_close = remove_table_on_close
        self._lock = threading.Lock()

    def _nft(self, args: Sequence[str], stdin: str | None = None, *, check: bool = True) -> tuple[int, str]:
        rc, out, err = self._run(args, stdin)
        if check and rc != 0:
            raise BackendError(f"nft が失敗しました(終了コード {rc}): {err.strip()[:300]}")
        return rc, out

    def _table_ok(self, doc: object) -> bool:
        """テーブルの構造が、期待どおり(set 4・チェーン 2・ルール 4)かを確かめる。"""
        items = doc.get("nftables", []) if isinstance(doc, dict) else []
        sets = {i["set"]["name"] for i in items if isinstance(i, dict) and isinstance(i.get("set"), dict) and "name" in i["set"]}
        chains = {i["chain"]["name"] for i in items if isinstance(i, dict) and isinstance(i.get("chain"), dict) and "name" in i["chain"]}
        rules = [json.dumps(i["rule"]) for i in items if isinstance(i, dict) and isinstance(i.get("rule"), dict)]
        return (set(_SETS) <= sets and {"input", "output"} <= chains
                and all(any(f"@{name}" in r and '"drop"' in r and chain == _rule_chain(r) for r in rules) for chain, _m, name in _RULES))

    def ensure_ready(self) -> None:
        with self._lock:
            rc, out = self._nft(["-j", "list", "table", FAMILY, TABLE], check=False)
            if rc == 0:
                try:
                    ok = self._table_ok(json.loads(out))
                except ValueError:
                    ok = False
                if ok:
                    return  # すでに正しい: 何も消さない(再起動しても、有効な遮断は残る)
                log.warning("テーブル %s %s の構造が想定と違うので、作り直します(その中の遮断は失われます)", FAMILY, TABLE)
                self._nft(["delete", "table", FAMILY, TABLE])
            self._nft(["-f", "-"], _setup_script())
            log.info("テーブル %s %s を作りました", FAMILY, TABLE)

    def add(self, direction: str, addr: str, ttl_s: int) -> bool:
        ip = _check(direction, addr)
        if ttl_s < 1:
            raise ValueError("ttl_s は 1 以上")
        name = _set_name(direction, ip.version)
        with self._lock:
            rc, _ = self._nft(["delete", "element", FAMILY, TABLE, name, "{ " + str(ip) + " }"], check=False)
            self._nft(["-f", "-"], f"add element {FAMILY} {TABLE} {name} {{ {ip} timeout {int(ttl_s)}s }}\n")
            return rc == 0

    def remove(self, direction: str, addr: str) -> bool:
        ip = _check(direction, addr)
        with self._lock:
            rc, _ = self._nft(["delete", "element", FAMILY, TABLE, _set_name(direction, ip.version), "{ " + str(ip) + " }"], check=False)
            return rc == 0

    def _entries(self, name: str) -> list[Entry]:
        _, out = self._nft(["-j", "list", "set", FAMILY, TABLE, name])
        try:
            doc = json.loads(out)
        except ValueError as exc:
            raise BackendError("nft の出力を JSON として読めません") from exc
        direction = "in" if name.startswith("block_in") else "out"
        found: list[Entry] = []
        for item in doc.get("nftables", []) if isinstance(doc, dict) else []:
            s = item.get("set") if isinstance(item, dict) else None
            for el in (s.get("elem", []) if isinstance(s, dict) else []):
                val, exp = (el, 0) if isinstance(el, str) else ((el.get("elem", {}).get("val"), el.get("elem", {}).get("expires", 0))
                                                              if isinstance(el, dict) else (None, 0))
                try:
                    found.append(Entry(direction, str(ipaddress.ip_address(val)), max(int(exp), 0)))
                except (ValueError, TypeError):
                    continue
        return found

    def list(self) -> list[Entry]:
        with self._lock:
            out: list[Entry] = []
            for name in _SETS:
                out += self._entries(name)
            return sorted(out, key=lambda e: (e.direction, e.addr))

    def flush(self) -> int:
        with self._lock:
            n = 0
            for name in _SETS:
                n += len(self._entries(name))
                self._nft(["flush", "set", FAMILY, TABLE, name])
            return n

    def close(self) -> None:
        if self._remove_on_close:
            with self._lock:
                self._nft(["delete", "table", FAMILY, TABLE], check=False)


def _rule_chain(rule_json: str) -> str:
    try:
        return str(json.loads(rule_json).get("chain", ""))
    except ValueError:
        return ""
