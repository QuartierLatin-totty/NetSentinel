"""遮断してよい相手かどうかの判定(core と responder が**同じコード**を、それぞれ独立に使う)。

原則
  * 遮断できるのは **単一の IP アドレス** だけ(範囲指定の仕組みが無い)。
  * 自分自身・ループバック・マルチキャスト・予約済み・リンクローカル・未指定・ブロードキャストは、常に拒否。
  * 自分のアドレス・ゲートウェイ・DNS サーバ(OS の設定から自動で取る)と、設定の `protect` は遮断しない
    (自己ロックアウトの防止: これを遮断すると、機器が外とつながらなくなる / 管理に戻れなくなる)。
  * 判定できない(事実が読めない)ときは、**遮断する側には倒さない**(読めたものだけで守り、読めなかったことは記録する)。

自動取得する事実(読み取りだけ。/proc と /etc の標準の場所。テストでは置き場所を差し替える)
  自分のアドレス: /proc/net/fib_trie(IPv4)・/proc/net/if_inet6(IPv6)
  ゲートウェイ  : /proc/net/route(IPv4)・/proc/net/ipv6_route(IPv6)
  DNS サーバ    : /etc/resolv.conf・/run/systemd/resolve/resolv.conf
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from netsentinel.core.models.response import normalize_addr

_MAX_FILE = 1 << 20  # これより大きいファイルは読まない(/proc と /etc の設定が、そんなに大きいはずがない)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def refusal_reason(addr: str, protected: Iterable[IPNetwork] = ()) -> str | None:
    """遮断してはいけない理由(日本語)。遮断してよければ None。addr は normalize_addr を通ったものでなくてもよい(ここで検査する)。"""
    try:
        text = normalize_addr(addr)
    except ValueError as exc:
        return str(exc)
    ip = ipaddress.ip_address(text)
    if ip.is_unspecified:
        return "未指定アドレス(0.0.0.0 / ::)は遮断できません"
    if ip.is_loopback:
        return "ループバックは遮断できません"
    if ip.is_multicast:
        return "マルチキャストは遮断できません"
    if ip.is_link_local:
        return "リンクローカルは遮断できません(同じセグメントの機器・近隣探索を壊すため)"
    if ip.is_reserved or (isinstance(ip, ipaddress.IPv4Address) and ip == ipaddress.IPv4Address("255.255.255.255")):
        return "予約済み / ブロードキャストのアドレスは遮断できません"
    for net in protected:
        if net.version == ip.version and ip in net:
            return f"保護対象です({net})"
    return None


def parse_networks(items: Iterable[str]) -> tuple[IPNetwork, ...]:
    """アドレス / CIDR の文字列を、ネットワークにする(IPv4 射影は IPv4 にする)。不正な値は ValueError。"""
    out: list[IPNetwork] = []
    for item in items:
        net = ipaddress.ip_network(item.strip(), strict=False)
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
            net = ipaddress.ip_network((net.network_address.ipv4_mapped, net.prefixlen - 96), strict=False)
        out.append(net)
    return tuple(out)


# ---------------------------------------------------------------- OS から取る事実


@dataclass(frozen=True, slots=True)
class HostFacts:
    local: tuple[str, ...] = ()  # この機器のアドレス
    gateways: tuple[str, ...] = ()
    dns: tuple[str, ...] = ()
    problems: tuple[str, ...] = field(default=())  # 読めなかった・形が想定外だったもの(読めた分だけで守っている、という記録)

    def protected(self) -> tuple[IPNetwork, ...]:
        return parse_networks((*self.local, *self.gateways, *self.dns))

    def local_set(self) -> frozenset[str]:
        return frozenset(self.local)


def _read(path: Path, problems: list[str]) -> str:
    try:
        with path.open("rb") as fh:
            data = fh.read(_MAX_FILE + 1)
    except FileNotFoundError:
        return ""
    except OSError as exc:
        problems.append(f"{path}: 読めません({exc.strerror or exc})")
        return ""
    if len(data) > _MAX_FILE:
        problems.append(f"{path}: 大きすぎます")
        return ""
    return data.decode("utf-8", "replace")


def _addr(text: str) -> str | None:
    try:
        return normalize_addr(text)
    except ValueError:
        return None


def parse_fib_trie(text: str) -> list[str]:
    """/proc/net/fib_trie の「|-- <addr>」の次の行が「/32 host LOCAL」のものが、この機器のアドレス。"""
    out: list[str] = []
    last = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("|--"):
            last = line[3:].strip()
        elif line.startswith("/32 host LOCAL") and last:
            a = _addr(last)
            if a is not None and a not in out:
                out.append(a)
    return out


def parse_if_inet6(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        fields = line.split()
        if fields and len(fields[0]) == 32:
            try:
                a = _addr(str(ipaddress.IPv6Address(bytes.fromhex(fields[0]))))
            except ValueError:
                continue
            if a is not None and a not in out:
                out.append(a)
    return out


def parse_route(text: str) -> list[str]:
    """/proc/net/route: 既定経路(Destination = 0、Flags に RTF_GATEWAY(2))のゲートウェイ。16 進・リトルエンディアン。"""
    out: list[str] = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 4:
            continue
        try:
            dest, gw, flags = int(f[1], 16), int(f[2], 16), int(f[3], 16)
        except ValueError:
            continue
        if dest == 0 and flags & 2 and gw != 0:
            a = _addr(socket.inet_ntoa(struct.pack("<I", gw)))
            if a is not None and a not in out:
                out.append(a)
    return out


def parse_ipv6_route(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 6 or len(f[0]) != 32 or len(f[4]) != 32:
            continue
        if f[0] == "0" * 32 and f[1] == "00" and f[4] != "0" * 32:
            try:
                a = _addr(str(ipaddress.IPv6Address(bytes.fromhex(f[4]))))
            except ValueError:
                continue
            if a is not None and a not in out:
                out.append(a)
    return out


def parse_resolv(text: str) -> list[str]:
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            a = _addr(parts[1].split("%", 1)[0])
            if a is not None and a not in out:
                out.append(a)
    return out


def read_host_facts(proc_root: str | Path = "/proc", etc_root: str | Path = "/etc", run_root: str | Path = "/run") -> HostFacts:
    """この機器のアドレス・ゲートウェイ・DNS を、OS から読む(読み取りだけ)。読めなかったものは problems に残す。"""
    proc, etc, run = Path(proc_root), Path(etc_root), Path(run_root)
    problems: list[str] = []
    local = parse_fib_trie(_read(proc / "net/fib_trie", problems)) + parse_if_inet6(_read(proc / "net/if_inet6", problems))
    gws = parse_route(_read(proc / "net/route", problems)) + parse_ipv6_route(_read(proc / "net/ipv6_route", problems))
    dns = parse_resolv(_read(etc / "resolv.conf", problems)) + parse_resolv(_read(run / "systemd/resolve/resolv.conf", problems))
    if not local:
        problems.append("この機器のアドレスを読み取れませんでした(自分宛ての判定ができません)")
    return HostFacts(tuple(dict.fromkeys(local)), tuple(dict.fromkeys(gws)), tuple(dict.fromkeys(dns)), tuple(problems))
