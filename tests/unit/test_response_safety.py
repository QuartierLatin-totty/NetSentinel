"""遮断してよい相手の判定(safety)と、OS の事実の読み取り(偽の /proc・/etc で)。"""

from __future__ import annotations

import ipaddress
import random
import socket
import struct

import pytest

from netsentinel.core.models.response import normalize_addr
from netsentinel.response.safety import (
    HostFacts,
    parse_fib_trie,
    parse_if_inet6,
    parse_ipv6_route,
    parse_networks,
    parse_resolv,
    parse_route,
    read_host_facts,
    refusal_reason,
)

PROTECTED = parse_networks(["192.0.2.1", "10.9.0.0/16", "2001:db8:1::/48"])


@pytest.mark.parametrize("addr", ["8.8.8.8", "203.0.113.9", "2606:4700::1111", "10.1.2.3", "192.168.1.50", "fd00::99"])
def test_ordinary_addresses_are_allowed(addr) -> None:
    assert refusal_reason(addr, PROTECTED) is None


@pytest.mark.parametrize("addr", [
    "0.0.0.0", "::", "127.0.0.1", "127.9.9.9", "::1", "224.0.0.1", "239.255.255.250", "ff02::1", "169.254.1.1", "fe80::1",
    "255.255.255.255", "240.0.0.1", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::ffff:224.0.0.1",
])
def test_special_addresses_are_always_refused(addr) -> None:
    assert refusal_reason(addr, ()) is not None


@pytest.mark.parametrize("addr", ["192.0.2.1", "::ffff:192.0.2.1", "10.9.0.7", "10.9.255.255", "2001:db8:1::abcd"])
def test_protected_addresses_and_networks_are_refused(addr) -> None:
    assert "保護" in refusal_reason(addr, PROTECTED)


@pytest.mark.parametrize("addr", ["10.0.0.0/8", "1.2.3.4/32", "1.2.3.4%eth0", " 1.2.3.4", "1.2.3.4 ", "1.2.3.4\n", "", "abc", "1.2.3", "1.2.3.4.5",
                                  "999.1.1.1", "１.２.３.４", "0x7f.1", "::ffff:1.2.3.4/96", "1.2.3.4,5.6.7.8", "any"])
def test_non_single_or_malformed_addresses_are_refused(addr) -> None:
    assert refusal_reason(addr, ()) is not None
    with pytest.raises(ValueError):
        normalize_addr(addr)


def test_ipv4_mapped_is_normalized_so_it_cannot_bypass_protection() -> None:
    assert normalize_addr("::ffff:192.0.2.1") == "192.0.2.1"
    assert refusal_reason("::ffff:192.0.2.1", PROTECTED) is not None
    assert normalize_addr("2001:DB8:0:0:0:0:0:1") == "2001:db8::1"


def test_protected_ipv4_mapped_network_is_converted() -> None:
    (net,) = parse_networks(["::ffff:10.1.0.0/112"])
    assert net == ipaddress.ip_network("10.1.0.0/16")


def test_random_text_never_crashes_and_allowed_means_valid_single_public_address() -> None:
    rng = random.Random(14)
    alphabet = "0123456789abcdefABCDEF.:/%- \x00　x"
    for _ in range(3000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        why = refusal_reason(text, PROTECTED)
        if why is None:
            ip = ipaddress.ip_address(normalize_addr(text))
            assert not (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved)
            assert text == text.strip() and "/" not in text and "%" not in text


def test_random_valid_addresses_agree_with_an_independent_oracle() -> None:
    """独立な検算: ipaddress の性質だけで「拒否すべきか」を別に書き、一致を見る。"""
    rng = random.Random(7)
    nets = [ipaddress.ip_network(n) for n in ("192.0.2.1/32", "10.9.0.0/16", "2001:db8:1::/48")]
    for _ in range(5000):
        if rng.random() < 0.5:
            ip = ipaddress.IPv4Address(rng.getrandbits(32))
        else:
            ip = ipaddress.IPv6Address(rng.getrandbits(128))
            if rng.random() < 0.3:
                ip = ipaddress.IPv6Address((0xFFFF << 32) | rng.getrandbits(32))
        eff = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
        expect = (eff.is_unspecified or eff.is_loopback or eff.is_multicast or eff.is_link_local or eff.is_reserved
                  or any(eff.version == n.version and eff in n for n in nets))
        assert (refusal_reason(str(ip), PROTECTED) is not None) == expect, ip


# ---------------------------------------------------------------- OS の事実

FIB = """\
Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.0.0.0/24 2 0 2
        |-- 10.0.0.0
           /32 link BROADCAST
           /24 link UNICAST
        |-- 10.0.0.5
           /32 host LOCAL
        |-- 10.0.0.255
           /32 link BROADCAST
Local:
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 127.255.255.255
        /32 link BROADCAST
"""


def test_parse_fib_trie_takes_only_host_local_addresses() -> None:
    assert parse_fib_trie(FIB) == ["10.0.0.5", "127.0.0.1"]
    assert parse_fib_trie("") == [] and parse_fib_trie("garbage\n|-- x\n/32 host LOCAL\n") == []


def test_parse_if_inet6() -> None:
    text = "fd000000000000000000000000000005 02 40 00 80   eth0\nfe800000000000000000000000000001 02 40 20 80   eth0\nshort 00\n"
    assert parse_if_inet6(text) == ["fd00::5", "fe80::1"]


def test_parse_route_reads_little_endian_default_gateway() -> None:
    gw = struct.unpack("<I", socket.inet_aton("10.0.0.1"))[0]
    text = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
            f"eth0\t00000000\t{gw:08X}\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
            "eth0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n"
            f"eth1\t00000000\t{gw:08X}\t0001\t0\t0\t0\t00000000\t0\t0\t0\n"  # ゲートウェイのフラグが無い: 数えない
            "bad line\n")
    assert parse_route(text) == ["10.0.0.1"]


def test_parse_ipv6_route() -> None:
    gw = "fe80" + "0" * 27 + "1"
    text = f"{'0' * 32} 00 {'0' * 32} 00 {gw} 00000064 00000001 00000000 00000003 eth0\n{'0' * 32} 00 {'0' * 32} 00 {'0' * 32} 00000100 1 0 00000001 lo\n"
    assert parse_ipv6_route(text) == ["fe80::1"]


def test_parse_resolv_handles_comments_scopes_and_garbage() -> None:
    text = "# c\nnameserver 10.0.0.53\nnameserver fe80::1%eth0 # x\nnameserver bad\nsearch example.com\n; nameserver 1.1.1.1\nnameserver\n"
    assert parse_resolv(text) == ["10.0.0.53", "fe80::1"]


def test_read_host_facts_from_a_fake_root(tmp_path) -> None:
    proc, etc, run = tmp_path / "proc", tmp_path / "etc", tmp_path / "run"
    (proc / "net").mkdir(parents=True)
    etc.mkdir()
    (run / "systemd/resolve").mkdir(parents=True)
    gw = struct.unpack("<I", socket.inet_aton("10.0.0.1"))[0]
    (proc / "net/fib_trie").write_text(FIB)
    (proc / "net/route").write_text(f"Iface\tDestination\tGateway\tFlags\nx\t00000000\t{gw:08X}\t0003\n")
    (etc / "resolv.conf").write_text("nameserver 127.0.0.53\n")
    (run / "systemd/resolve/resolv.conf").write_text("nameserver 10.0.0.53\nnameserver 127.0.0.53\n")
    f = read_host_facts(proc, etc, run)
    assert f.local == ("10.0.0.5", "127.0.0.1") and f.gateways == ("10.0.0.1",) and f.dns == ("127.0.0.53", "10.0.0.53")
    assert f.problems == ()  # 無いファイル(if_inet6 など)は、問題ではない(IPv6 が無い機器もある)
    assert refusal_reason("10.0.0.1", f.protected()) and refusal_reason("10.0.0.5", f.protected()) and refusal_reason("10.0.0.53", f.protected())
    assert refusal_reason("10.0.0.77", f.protected()) is None


def test_missing_or_huge_files_are_reported_not_fatal(tmp_path) -> None:
    f = read_host_facts(tmp_path / "none", tmp_path / "none", tmp_path / "none")
    assert f.local == () and any("読み取れません" in p for p in f.problems)
    (tmp_path / "net").mkdir()
    (tmp_path / "net/fib_trie").write_bytes(b"x" * ((1 << 20) + 5))
    assert any("大きすぎ" in p for p in read_host_facts(tmp_path, tmp_path / "none", tmp_path / "none").problems)


def test_facts_helpers() -> None:
    f = HostFacts(local=("10.0.0.5",), gateways=("10.0.0.1",), dns=("10.0.0.53",))
    assert f.local_set() == {"10.0.0.5"} and len(f.protected()) == 3
