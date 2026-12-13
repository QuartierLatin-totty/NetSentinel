"""FlowTable のランダム負荷テスト: 保存則、独立オラクルとの一致、上限、タイムアウトの不変条件。

オラクルは「向き付きの 5-tuple ごとに、パケット数・バイト数・ペイロード・TCP フラグの OR を数えるだけ」の単純な辞書で、
FlowTable(正規化・client/server の推定・分割・追い出し・再起動)とは独立。
どれだけ記録が分割されても、記録を向き付きキーに戻して足し合わせれば、オラクルと一致しなければならない。
"""

from __future__ import annotations

import random
from collections import defaultdict

import pytest
from flow_builders import ACK, FIN, RST, SYN, pkt

from netsentinel.core.models import Direction, EndReason, TcpState
from netsentinel.core.models.packet import F_FRAGMENT, F_MALFORMED, F_TRUNCATED, PROTO_TCP
from netsentinel.flow import FlowConfig, FlowTable, ListExporter

HOSTS4 = [f"10.0.0.{i}" for i in range(1, 7)]
HOSTS6 = ["2001:db8::1", "2001:db8::2"]
TCP_FLAGS = [SYN, SYN | ACK, ACK, ACK | 8, FIN | ACK, RST, RST | ACK, 0]


def workload(rng: random.Random, n: int, *, ordered: bool) -> list:
    out = []
    t = 0.0
    for _ in range(n):
        r = rng.random()
        t += rng.choice([0.0, 0.001, 0.01, 0.1, 1.0]) if r < 0.97 else rng.choice([5.0, 20.0, 100.0])
        ts = t
        if not ordered and rng.random() < 0.1:
            ts = max(0.0, t - rng.choice([0.001, 0.5, 3.0]))
        v6 = rng.random() < 0.15
        hosts = HOSTS6 if v6 else HOSTS4
        a, b = rng.sample(hosts, 2)
        proto = rng.choice([6, 6, 6, 17, 17, 1])
        sport, dport = (rng.choice([1000, 1001, 80, 443]), rng.choice([80, 443, 53, 1000])) if proto != 1 else (0, 0)
        pflags = rng.choice([0, 0, 0, 0, F_MALFORMED, F_TRUNCATED, F_FRAGMENT])
        payload = rng.choice([0, 0, 1, 100, 1400])
        p = pkt(ts, a, sport, b, dport, proto=proto, flags=rng.choice(TCP_FLAGS), seq=rng.choice([1, 2, 3]),
                payload=payload, wire=54 + payload + rng.choice([0, 0, 4]), vlan=rng.choice([-1, -1, -1, 5]),
                direction=rng.choice([Direction.IN, Direction.OUT]), ifindex=rng.choice([1, 1, 2]), pflags=pflags,
                payload_off=rng.choice([54, 54, 54, 0]) if proto == 6 else 42)
        if rng.random() < 0.03:
            p = p._replace(ip_version=0)  # ARP など
        out.append(p)
    return out


def config_for(rng: random.Random) -> FlowConfig:
    max_flows = rng.choice([4, 10, 40, 1000])
    return FlowConfig(
        tcp_idle_timeout_s=rng.choice([5, 30]), other_idle_timeout_s=rng.choice([2, 10]),
        unanswered_timeout_s=rng.choice([1, 5]), closed_linger_s=rng.choice([0.5, 3]), active_timeout_s=rng.choice([10, 60, 1e6]),
        sweep_interval_s=rng.choice([0.01, 1]), max_flows=max_flows, max_unanswered=rng.randint(1, max_flows),
        loopback_ifindexes=frozenset({1}) if rng.random() < 0.5 else frozenset())


def accepted(packets, cfg: FlowConfig):
    return [p for p in packets if p.ip_version and not (p.direction == Direction.IN and p.ifindex in cfg.loopback_ifindexes)]


def directional(packets):
    """オラクル: 向き付きキー → [packets, bytes, payload, tcp フラグの OR]。"""
    acc: dict = defaultdict(lambda: [0, 0, 0, 0])
    for p in packets:
        tcp = p.proto == PROTO_TCP and p.payload_off != 0
        key = (p.ip_version, p.proto, p.vlan, p.src, p.sport, p.dst, p.dport)
        e = acc[key]
        e[0] += 1
        e[1] += p.wire_len
        e[2] += p.payload_len
        e[3] |= p.tcp_flags if tcp else 0
    return dict(acc)


def from_records(records):
    acc: dict = defaultdict(lambda: [0, 0, 0, 0])
    for r in records:
        for (src, sport, dst, dport, n, b, pl, tf) in (
                (r.client_addr, r.client_port, r.server_addr, r.server_port, r.c2s_packets, r.c2s_bytes, r.c2s_payload, r.c2s_tcp_flags),
                (r.server_addr, r.server_port, r.client_addr, r.client_port, r.s2c_packets, r.s2c_bytes, r.s2c_payload, r.s2c_tcp_flags)):
            if n == 0:
                continue
            e = acc[(r.ip_version, r.proto, r.vlan, src, sport, dst, dport)]
            e[0] += n
            e[1] += b
            e[2] += pl
            e[3] |= tf
    return dict(acc)


def check_structure(table: FlowTable, cfg: FlowConfig) -> None:
    un, an = table._unanswered, table._answered
    assert len(un) + len(an) <= cfg.max_flows and len(un) <= cfg.max_unanswered
    for key, f in un.items():
        assert f.key == key and not f.answered
    for key, f in an.items():
        assert f.key == key and f.answered
    assert not set(un) & set(an)


def timeout_for(cfg: FlowConfig, *, closed: bool, answered: bool, tcp: bool) -> float:
    if closed:
        return cfg.closed_linger_s
    if not answered:
        return cfg.unanswered_timeout_s
    return cfg.tcp_idle_timeout_s if tcp else cfg.other_idle_timeout_s


@pytest.mark.parametrize("seed", range(60))
@pytest.mark.parametrize("ordered", [True, False])
def test_conservation_oracle_and_limits_on_random_workloads(seed: int, ordered: bool) -> None:
    rng = random.Random(seed * 2 + ordered)
    cfg = config_for(rng)
    packets = workload(rng, 600, ordered=ordered)
    ex = ListExporter()
    table = FlowTable([ex], cfg)
    i = 0
    while i < len(packets):
        n = rng.randint(1, 40)
        batch = packets[i:i + n]
        table.on_packets([None] * len(batch), batch)
        i += n
        check_structure(table, cfg)
        if rng.random() < 0.2:
            table.tick(table._now + rng.choice([0, 1, 10**9, 7 * 10**9]))
            check_structure(table, cfg)
        if ordered:  # 時刻が逆行しないなら、tick の直後に期限切れのフローは残らない
            table.tick(table._now)
            for r in table.snapshot():
                closed = r.tcp_state in (TcpState.CLOSED, TcpState.RESET)
                limit = timeout_for(cfg, closed=closed, answered=r.answered, tcp=r.proto == PROTO_TCP)
                assert table._now - r.end_ns < limit * 1e9, (r, table._now)
    table.tick(table._now)
    live = table.snapshot()
    ok = accepted(packets, cfg)
    st = table.stats()
    assert st.packets == len(ok) and st.ignored_non_ip == sum(1 for p in packets if not p.ip_version)

    # 保存則(出力済み + 残っている) と 向き付きオラクルの一致(終了前の状態でも成り立つ)
    everything = ex.records + live
    assert sum(r.packets for r in everything) == len(ok)
    assert sum(r.bytes for r in everything) == sum(p.wire_len for p in ok)
    assert sum(r.payload for r in everything) == sum(p.payload_len for p in ok)
    assert from_records(everything) == directional(ok)
    tcp_ok = [p for p in ok if p.proto == PROTO_TCP and p.payload_off != 0]
    assert sum(r.syn_count for r in everything) == sum(1 for p in tcp_ok if p.tcp_flags & SYN and not p.tcp_flags & ACK)
    assert sum(r.fin_count for r in everything) == sum(1 for p in tcp_ok if p.tcp_flags & FIN)
    assert sum(r.rst_count for r in everything) == sum(1 for p in tcp_ok if p.tcp_flags & RST)
    assert sum(r.anomalous_packets for r in everything) == sum(1 for p in ok if p.flags & (F_MALFORMED | F_TRUNCATED | F_FRAGMENT))

    table.close()
    assert len(table) == 0 and from_records(ex.records) == directional(ok)
    # 作ったフロー = 終わったフロー + 残っているフロー(ACTIVE_TIMEOUT は区切りで、フローは終わらない)
    assert st.flows_created == st.exported - st.exported_by_reason.get("ACTIVE_TIMEOUT", 0) + len(live)

    for r in ex.records:
        assert r.packets > 0 and r.start_ns <= r.end_ns
        assert r.end_reason is not None and (r.tcp_state is TcpState.NONE or r.proto == PROTO_TCP)
        if r.midstream:
            assert r.proto == PROTO_TCP
        if r.end_reason is EndReason.CLOSED:
            assert r.tcp_state is TcpState.CLOSED
        if r.end_reason is EndReason.RESET:
            assert r.tcp_state is TcpState.RESET
        if r.end_reason is EndReason.IDLE_TIMEOUT:
            assert r.tcp_state not in (TcpState.CLOSED, TcpState.RESET)
    # 同じ flow_id の segment は 0 から連続し、時間順
    by_id: dict[int, list] = defaultdict(list)
    for r in ex.records:
        by_id[r.flow_id].append(r)
    for rs in by_id.values():
        rs.sort(key=lambda r: r.segment)
        assert [r.segment for r in rs] == list(range(rs[0].segment, rs[0].segment + len(rs)))
        assert len({(r.client_addr, r.client_port, r.server_addr, r.server_port, r.proto, r.vlan) for r in rs}) == 1


@pytest.mark.parametrize("seed", range(20))
def test_idle_expiry_happens_no_earlier_than_the_timeout(seed: int) -> None:
    """出力した時点の時計と、記録の最終パケット時刻の差が、その種類のタイムアウト以上であること(早すぎる出力が無い)。"""
    rng = random.Random(1000 + seed)
    cfg = config_for(rng)
    packets = workload(rng, 500, ordered=True)
    seen: list[tuple[int, object]] = []

    class Spy:
        def on_flow(self, record) -> None:
            seen.append((table._now, record))

        def close(self) -> None:
            pass

    table = FlowTable([Spy()], cfg)
    for p in packets:
        table.on_packets([None], [p])
    for now, r in seen:
        if r.end_reason in (EndReason.IDLE_TIMEOUT, EndReason.CLOSED, EndReason.RESET):
            closed = r.end_reason in (EndReason.CLOSED, EndReason.RESET)
            limit = timeout_for(cfg, closed=closed, answered=r.answered, tcp=r.proto == PROTO_TCP)
            assert now - r.end_ns >= limit * 1e9, (r, now)
