"""FeatureAggregator: 別の方法(素朴な再計算)との一致、保存則、上限、合成、壊れた入力。"""

from __future__ import annotations

import ipaddress
import random
from collections import defaultdict

import pytest
from detect_builders import a

from netsentinel.core.models import Direction, PacketSummary
from netsentinel.core.models.packet import PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_RST, TCP_SYN
from netsentinel.detect.aggregate import FeatureAggregator
from netsentinel.detect.config import AggregateConfig
from netsentinel.detect.netset import IpSet

NS = 1_000_000_000


def home() -> IpSet:
    s = IpSet()
    s.add_text("10.0.0.0/8")
    s.freeze()
    return s


def pkt(t: float, src: str, dst: str, *, proto: int = PROTO_TCP, flags: int = 0, dport: int = 443, sport: int = 40000, wire: int = 100,
        d: Direction = Direction.OUT, ifindex: int = 1, ip_version: int = 4) -> PacketSummary:
    return PacketSummary(round(t * NS), d, ifindex, wire, wire, ip_version=ip_version, src=a(src), dst=a(dst), proto=proto, sport=sport,
                         dport=dport, tcp_flags=flags)


def test_basic_counts_for_one_host() -> None:
    ag = FeatureAggregator(home())
    ag.add([pkt(1, "10.0.0.5", "198.51.100.1", flags=TCP_SYN, dport=443),
            pkt(1.1, "198.51.100.1", "10.0.0.5", flags=TCP_SYN | TCP_ACK, dport=40000, sport=443, wire=60, d=Direction.IN),
            pkt(1.2, "10.0.0.5", "198.51.100.2", flags=TCP_SYN, dport=22),
            pkt(1.3, "198.51.100.2", "10.0.0.5", flags=TCP_RST, dport=40000, sport=22, wire=40, d=Direction.IN),
            pkt(1.4, "10.0.0.5", "198.51.100.1", flags=TCP_ACK, dport=443, wire=200)])
    f = ag.features(a("10.0.0.5"))
    assert (f.bytes_out, f.bytes_in, f.packets_out, f.packets_in) == (400, 100, 3, 2)
    assert (f.attempts, f.fails, f.peers, f.ports, f.peers_capped, f.window_s) == (2, 1, 2, 2, False, 600)
    assert ag.features(a("198.51.100.1")) is None  # 外部のホストは追わない
    assert ag.hosts() == [a("10.0.0.5")]


def test_matches_a_naive_recount_on_random_traffic() -> None:
    rng = random.Random(3)
    hosts = [f"10.0.0.{i}" for i in range(1, 8)]
    peers = [f"198.51.100.{i}" for i in range(1, 40)]
    pk: list[PacketSummary] = []
    t = 0.0
    for _ in range(4000):
        t += rng.random() * 0.4  # 約 1,600 秒 = 160 区間 → 窓(60 区間)を越えて流れる
        h, p = rng.choice(hosts), rng.choice(peers)
        out = rng.random() < 0.6
        fl = rng.choice([0, TCP_SYN, TCP_ACK, TCP_RST, TCP_SYN | TCP_ACK])
        pk.append(pkt(t, h, p, flags=fl, dport=rng.choice([22, 80, 443, 8080]), wire=rng.randrange(40, 1500)) if out
                  else pkt(t, p, h, flags=fl, sport=443, wire=rng.randrange(40, 1500), d=Direction.IN))
    ag = FeatureAggregator(home())
    for i in range(0, len(pk), 100):
        ag.add(pk[i:i + 100])
    head = pk[-1].ts_ns // (10 * NS)
    for n in (1, 6, 60):
        want: dict[bytes, dict] = defaultdict(lambda: dict(bi=0, bo=0, pi=0, po=0, at=0, fa=0, pe=set(), po_=set()))
        for s in pk:
            if s.ts_ns // (10 * NS) <= head - n:
                continue
            h = s.src if s.src in home() else s.dst
            w = want[h]
            if s.src == h:
                w["bo"] += s.wire_len
                w["po"] += 1
                w["at"] += (s.tcp_flags & (TCP_SYN | TCP_ACK)) == TCP_SYN
                w["pe"].add(s.dst)
                w["po_"].add(s.dport)
            else:
                w["bi"] += s.wire_len
                w["pi"] += 1
                w["fa"] += bool(s.tcp_flags & TCP_RST)
        for h in hosts:
            got = ag.features(a(h), last_slots=n)
            w = want.get(a(h))
            if w is None:
                assert got is None or got.packets_in + got.packets_out == 0
                continue
            assert (got.bytes_in, got.bytes_out, got.packets_in, got.packets_out, got.attempts, got.fails, got.peers, got.ports) == \
                   (w["bi"], w["bo"], w["pi"], w["po"], w["at"], w["fa"], len(w["pe"]), len(w["po_"])), (h, n)
    assert ag.stale == 0 and ag.overflow_hosts == 0 and not ag.features(a("10.0.0.1")).peers_capped


def test_old_slots_are_dropped_and_memory_returns_to_zero() -> None:
    ag = FeatureAggregator(home(), AggregateConfig(slots=6))
    ag.add([pkt(1, "10.0.0.5", f"198.51.100.{i}", dport=1000 + i) for i in range(20)])
    assert ag.entries() == 40
    ag.add([pkt(1000, "10.0.0.6", "198.51.100.1")])  # 窓(60 秒)よりずっと後
    assert ag.hosts() == [a("10.0.0.6")] and ag.entries() == 2  # 古い区間の相手・ポートも、数から引かれている
    ag.add([pkt(5, "10.0.0.5", "198.51.100.1")])  # 窓の外の、遅れて届いたパケット
    assert ag.stale == 1 and a("10.0.0.5") not in ag.hosts()


def test_limits_hold_under_hostile_input() -> None:
    cfg = AggregateConfig(max_hosts=5, max_distinct=10, max_set_entries=40)
    ag = FeatureAggregator(home(), cfg)
    ag.add([pkt(1, f"10.1.0.{i}", "198.51.100.1") for i in range(50)])  # 送信元を偽って増やす
    assert len(ag.hosts()) == 5 and ag.overflow_hosts == 45
    ag2 = FeatureAggregator(home(), cfg)
    ag2.add([pkt(1 + i * 0.001, "10.0.0.5", str(ipaddress.ip_address(0xC6336400 + i)), dport=2000 + i) for i in range(500)])  # スキャン
    f = ag2.features(a("10.0.0.5"))
    assert f.peers == 10 and f.ports == 10 and f.peers_capped and f.ports_capped  # 上限で止まり、「以上」だとわかる
    assert f.packets_out == 500 and ag2.entries() <= 40 and ag2.overflow_entries > 0  # 通信量は、種類の上限に関係なく正確
    many = FeatureAggregator(home(), AggregateConfig(max_distinct=1000, max_set_entries=40))
    many.add([pkt(1, f"10.0.0.{1 + i % 200}", f"198.51.{i % 250}.{i // 250 + 1}") for i in range(400)])
    assert many.entries() <= 40  # 全体の上限


def test_merge_equals_feeding_everything_to_one() -> None:
    rng = random.Random(5)
    pk = [pkt(rng.random() * 300, f"10.0.0.{rng.randrange(1, 6)}", f"198.51.100.{rng.randrange(1, 30)}", flags=rng.choice([0, TCP_SYN]),
              dport=rng.choice([22, 80, 443]), wire=rng.randrange(40, 1500)) for _ in range(1500)]
    pk.sort(key=lambda s: s.ts_ns)
    whole, left, right = (FeatureAggregator(home()) for _ in range(3))
    whole.add(pk)
    left.add(pk[0::2])
    right.add(pk[1::2])
    left.merge(right)
    for i in range(1, 6):
        assert left.features(a(f"10.0.0.{i}")) == whole.features(a(f"10.0.0.{i}"))
    assert right.features(a("10.0.0.1")) is not None and right.entries() > 0  # 合わせても、相手(other)は変わらない
    with pytest.raises(ValueError):
        left.merge(FeatureAggregator(home(), AggregateConfig(slot_s=5)))


def test_ignores_non_ip_loopback_copies_and_never_raises_on_odd_packets() -> None:
    ag = FeatureAggregator(home(), loopback_ifindexes=frozenset({1}))
    odd = [PacketSummary(1 * NS, Direction.OUT, 1, 60, 60),  # IP でない(ARP など)
           PacketSummary(1 * NS, Direction.OUT, 1, 60, 60, ip_version=4, src=b"", dst=b""),
           pkt(1, "10.0.0.5", "10.0.0.6", d=Direction.IN, ifindex=1),  # ループバックの IN 側の複製
           pkt(1, "10.0.0.5", "10.0.0.6", proto=PROTO_UDP, dport=0, d=Direction.OUT, ifindex=1)]
    ag.add(odd)
    f5, f6 = ag.features(a("10.0.0.5")), ag.features(a("10.0.0.6"))
    assert f5.packets_out == 1 and f5.peers == 0 and f5.ports == 0 and f6.packets_in == 1  # 内部どうしは、通信量だけ(外部の相手ではない)


def test_aggregate_config_validation() -> None:
    for bad in ({"slot_s": 0}, {"slots": 0}, {"max_hosts": 0}, {"max_distinct": 0}, {"max_set_entries": 0}):
        with pytest.raises(ValueError):
            AggregateConfig(**bad)


def test_external_bytes_exclude_lan_and_dirty_hosts_are_taken_once() -> None:
    ag = FeatureAggregator(home())
    ag.add([pkt(1, "10.0.0.5", "198.51.100.1", wire=300), pkt(1, "10.0.0.5", "10.0.0.6", wire=700),
            pkt(1, "198.51.100.1", "10.0.0.5", wire=50, d=Direction.IN)])
    f = ag.features(a("10.0.0.5"))
    assert (f.bytes_out, f.ext_bytes_out, f.bytes_in, f.ext_bytes_in) == (1000, 300, 50, 50)
    f6 = ag.features(a("10.0.0.6"))
    assert (f6.bytes_in, f6.ext_bytes_in) == (700, 0)  # LAN の中の通信は、外部の量に入らない
    assert ag.take_dirty() == {a("10.0.0.5"), a("10.0.0.6")} and ag.take_dirty() == set()
    ag.add([pkt(2, "10.0.0.5", "198.51.100.1")])
    assert ag.take_dirty() == {a("10.0.0.5")}


def test_merge_keeps_external_bytes() -> None:
    left, right = FeatureAggregator(home()), FeatureAggregator(home())
    left.add([pkt(1, "10.0.0.5", "198.51.100.1", wire=300)])
    right.add([pkt(1, "10.0.0.5", "198.51.100.2", wire=500), pkt(1, "10.0.0.5", "10.0.0.9", wire=900)])
    left.merge(right)
    f = left.features(a("10.0.0.5"))
    assert (f.bytes_out, f.ext_bytes_out, f.peers) == (1700, 800, 2)
