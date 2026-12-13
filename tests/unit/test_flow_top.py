"""FlowTable.top(): 全フローの記録を作らずに、上位 n 件だけを取る。snapshot() を全部並べ替えた結果と一致すること。"""

from __future__ import annotations

import random

import pytest
from flow_builders import handshake, pkt

from netsentinel.core.models import FlowRecord
from netsentinel.flow import FlowConfig, FlowTable


def make_table(seed: int = 0, flows: int = 300) -> FlowTable:
    rng = random.Random(seed)
    table = FlowTable([], FlowConfig(max_flows=10_000, max_unanswered=5_000))
    t = 0.0
    for i in range(flows):
        sport = 1024 + i
        for p in handshake(t, sport=sport):
            table.process(p)
        for _ in range(rng.randrange(0, 40)):
            t += 0.001
            table.process(pkt(t, "10.0.0.1", sport, "10.0.0.2", 443, flags=0x10, payload=rng.randrange(0, 1400)))
        for _ in range(rng.randrange(0, 30)):  # server → client の方が多いフローも(片方向だけ数える実装を見抜く)
            t += 0.001
            table.process(pkt(t, "10.0.0.2", 443, "10.0.0.1", sport, flags=0x10, payload=rng.randrange(0, 1400)))
        if rng.random() < 0.3:  # 応答の無いフロー(SYN の再送 = 同じ seq の SYN を何度も)
            for k in range(rng.randrange(1, 8)):
                table.process(pkt(t, "10.0.0.9", 40000 + i, "10.0.0.2", 80, flags=0x02, seq=777))
        if rng.random() < 0.2:  # FIN を出したフロー(syn 以外のカウンタと取り違えない)
            for _ in range(rng.randrange(1, 4)):
                table.process(pkt(t, "10.0.0.1", sport, "10.0.0.2", 443, flags=0x11))
        t += 0.01
    return table


def full_sort(table: FlowTable, by: str) -> list[FlowRecord]:
    key = {"bytes": lambda r: r.bytes, "packets": lambda r: r.packets, "syn": lambda r: r.syn_count}[by]
    return sorted(table.snapshot(), key=lambda r: (-key(r), r.flow_id))


@pytest.mark.parametrize("by", ["bytes", "packets", "syn"])
@pytest.mark.parametrize("n", [1, 5, 50, 100_000])
def test_top_equals_full_sort(by: str, n: int) -> None:
    table = make_table(seed=n)
    assert table.top(n, by) == full_sort(table, by)[:n]


def test_top_returns_live_records_without_mutating_the_table() -> None:
    table = make_table(1, flows=20)
    before = table.stats()
    top = table.top(3)
    assert all(r.end_reason is None for r in top) and table.stats() == before and len(table) == before.flows_active
    assert table.top(3) == top  # 何度呼んでも同じ(状態を変えない)


def test_ties_break_by_flow_id() -> None:
    table = FlowTable([], FlowConfig())
    for i in range(5):
        table.process(pkt(1.0 + i, "10.0.0.1", 5000 + i, "10.0.0.2", 80, flags=0x10, payload=100))
    assert [r.flow_id for r in table.top(5, "bytes")] == [1, 2, 3, 4, 5]


def test_top_handles_empty_table_and_nonpositive_n() -> None:
    table = FlowTable([], FlowConfig())
    assert table.top(5) == []
    table.process(pkt(1.0, "10.0.0.1", 5000, "10.0.0.2", 80, flags=0x10))
    assert table.top(0) == [] and table.top(-3) == []


def test_top_rejects_unknown_key() -> None:
    with pytest.raises(ValueError):
        FlowTable([], FlowConfig()).top(3, "duration")


def test_top_finds_a_big_flow_among_a_syn_flood() -> None:
    table = FlowTable([], FlowConfig(max_flows=5000, max_unanswered=1000))
    for p in handshake(0.0, sport=44444):
        table.process(p)
    table.process(pkt(0.5, "10.0.0.1", 44444, "10.0.0.2", 443, flags=0x10, payload=1400, wire=1454))
    for i in range(20_000):
        table.process(pkt(1.0 + i / 10_000, f"192.0.{i // 250 % 250}.{i % 250 + 1}", 1024 + i % 60000, "10.0.0.2", 443, flags=0x02))
    top = table.top(1, "bytes")[0]
    assert top.client_port == 44444 and top.answered  # 成立した通信は flood で追い出されず、上位に残る
