"""IpSet: 許可リスト・自宅ネットワーク・悪性 IP の一覧に使う、アドレスの集合。ipaddress による総当たりを正解として照合する。"""

from __future__ import annotations

import ipaddress
import random

import pytest

from netsentinel.detect.netset import PRIVATE_NETWORKS, IpSet, ip_text, parse_set


def packed(text: str) -> bytes:
    return ipaddress.ip_address(text).packed


def test_exact_and_network_membership() -> None:
    s = parse_set(["192.0.2.7", "10.0.0.0/8", "2001:db8::/32", "2001:db9::1"])
    assert packed("192.0.2.7") in s and packed("192.0.2.8") not in s
    assert packed("10.255.255.255") in s and packed("10.0.0.0") in s and packed("11.0.0.0") not in s and packed("9.255.255.255") not in s
    assert packed("2001:db8:ffff::1") in s and packed("2001:db7::1") not in s and packed("2001:db9::1") in s and packed("2001:db9::2") not in s


def test_boundaries_of_a_range_are_inclusive() -> None:
    s = parse_set(["198.51.100.0/24"])
    assert packed("198.51.100.0") in s and packed("198.51.100.255") in s
    assert packed("198.51.99.255") not in s and packed("198.51.101.0") not in s


def test_overlapping_and_adjacent_ranges_are_merged_without_losing_coverage() -> None:
    s = parse_set(["10.0.0.0/25", "10.0.0.128/25", "10.0.0.64/26", "10.0.2.0/24"])
    assert packed("10.0.0.0") in s and packed("10.0.0.127") in s and packed("10.0.0.128") in s and packed("10.0.0.255") in s
    assert packed("10.0.1.0") not in s and packed("10.0.2.9") in s
    assert s._starts[0] == [int(ipaddress.ip_address("10.0.0.0")), int(ipaddress.ip_address("10.0.2.0"))]  # noqa: SLF001 - 隣り合う 2 つは 1 つに併合


def test_ipv4_mapped_ipv6_is_the_same_address() -> None:
    s = parse_set(["192.0.2.7", "198.51.100.0/24"])
    assert packed("::ffff:192.0.2.7") in s and packed("::ffff:198.51.100.9") in s and packed("::ffff:192.0.2.8") not in s
    s2 = parse_set(["::ffff:203.0.113.5"])
    assert packed("203.0.113.5") in s2


def test_host_bits_in_cidr_are_accepted_and_garbage_is_rejected() -> None:
    s = IpSet()
    s.add_text(" 192.0.2.77/24 ")
    assert packed("192.0.2.1") in s
    for bad in ("", "not-an-ip", "1.2.3.4/33", "1.2.3", "2001:db8::/129"):
        with pytest.raises(ValueError):
            s.add_text(bad)


def test_non_address_inputs_are_never_members() -> None:
    s = parse_set(["0.0.0.0/0"])
    assert b"" not in s and b"abc" not in s and "10.0.0.1" not in s and None not in s and packed("1.2.3.4") in s


def test_entry_limit() -> None:
    s = IpSet(max_entries=3)
    for i in range(3):
        s.add_text(f"192.0.2.{i}")
    with pytest.raises(ValueError, match="多すぎ"):
        s.add_text("192.0.2.9")
    with pytest.raises(ValueError):
        IpSet(max_entries=0)


def test_adding_after_a_lookup_is_picked_up() -> None:
    s = IpSet()
    s.add_text("10.0.0.0/8")
    assert packed("10.1.1.1") in s
    s.add_text("172.16.0.0/12")
    assert packed("172.20.0.1") in s


def test_random_agreement_with_a_brute_force_oracle() -> None:
    rnd = random.Random(13)
    nets = []
    for _ in range(60):
        if rnd.random() < 0.8:
            nets.append(ipaddress.ip_network((rnd.getrandbits(32), rnd.choice([8, 12, 16, 20, 24, 28, 31, 32])), strict=False))
        else:
            nets.append(ipaddress.ip_network((rnd.getrandbits(128), rnd.choice([16, 32, 48, 64, 120, 128])), strict=False))
    s = IpSet()
    for n in nets:
        s.add_network(n)
    probes = [packed(str(ipaddress.ip_address(rnd.getrandbits(32)))) for _ in range(1500)] + [rnd.getrandbits(128).to_bytes(16, "big") for _ in range(1500)]
    for n in nets:  # 各ネットワークの両端と、その外側の隣
        for v in (int(n.network_address), int(n.broadcast_address), int(n.network_address) - 1, int(n.broadcast_address) + 1):
            size = 4 if n.version == 4 else 16
            if 0 <= v < 1 << (8 * size):
                probes.append(v.to_bytes(size, "big"))
    for p in probes:
        ip = ipaddress.ip_address(p)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        assert (p in s) == any(ip in n for n in nets if n.version == ip.version), ip


def test_private_networks_cover_the_home_ranges_and_nothing_public() -> None:
    home = parse_set(PRIVATE_NETWORKS)
    for ok in ("10.1.2.3", "172.31.255.255", "192.168.0.1", "169.254.1.1", "127.0.0.1", "fe80::1", "fd12:3456::1", "::1", "100.64.0.1"):
        assert packed(ok) in home, ok
    for no in ("8.8.8.8", "172.32.0.1", "192.169.0.1", "203.0.113.5", "2001:db8::1", "1.1.1.1"):
        assert packed(no) not in home, no


def test_ip_text() -> None:
    assert ip_text(packed("192.0.2.1")) == "192.0.2.1" and ip_text(packed("2001:db8::1")) == "2001:db8::1"
    assert ip_text(packed("::ffff:192.0.2.1")) == "192.0.2.1" and ip_text(b"") == "" and ip_text(b"abc") == ""
