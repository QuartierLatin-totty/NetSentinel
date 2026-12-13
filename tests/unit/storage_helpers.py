"""保存層のテストの共通部品。"""

from __future__ import annotations

import ipaddress
import os

import pytest

from netsentinel.core.models import Counters, EndReason, FlowRecord, TcpState
from netsentinel.storage import MemoryRepository, PostgresConnector, SqlRepository, SqliteConnector

NS = 1_000_000_000
T0 = 1_700_000_000 * NS  # 60 の倍数ではない必要はないが、固定の基準時刻


def mkflow(i: int = 0, *, run_end: int | None = None, v6: bool = False, **over) -> FlowRecord:
    """i ごとに違うフロー。end_ns は T0 + i 秒(run_end で上書き)。"""
    if v6:
        c, s, ver = ipaddress.ip_address(f"2001:db8::{i + 1:x}").packed, ipaddress.ip_address("2001:db8:ffff::1").packed, 6
    else:
        c, s, ver = ipaddress.ip_address(f"10.0.{(i >> 8) & 255}.{i & 255}").packed, ipaddress.ip_address("93.184.216.34").packed, 4
    end = T0 + i * NS if run_end is None else run_end
    base = dict(
        flow_id=i + 1, segment=0, ip_version=ver, proto=6, vlan=-1, client_addr=c, client_port=40000 + (i % 1000),
        server_addr=s, server_port=443, start_ns=end - 5 * NS, end_ns=end, c2s_packets=10 + i, c2s_bytes=1500 + i,
        c2s_payload=1000 + i, s2c_packets=8, s2c_bytes=(1 << 40) + i, s2c_payload=7000, c2s_tcp_flags=0x1B, s2c_tcp_flags=0x12,
        syn_count=1, fin_count=2, rst_count=0, anomalous_packets=0, tcp_state=TcpState.CLOSED, midstream=False,
        answered=True, end_reason=EndReason.CLOSED)
    base.update(over)
    return FlowRecord(**base)


def mkcounters(k: int = 1) -> Counters:
    return Counters(*(k * (i + 1) for i in range(len(Counters._fields))))


def pg_dsn() -> str | None:
    return os.environ.get("NETSENTINEL_TEST_PG_DSN") or None


def make_repo(kind: str, tmp_path) -> SqlRepository | MemoryRepository:
    if kind == "memory":
        return MemoryRepository()
    if kind == "sqlite":
        return SqlRepository(SqliteConnector(tmp_path / "t.db"))
    if kind == "sqlite-mem":
        return SqlRepository(SqliteConnector(":memory:"))
    if kind == "postgres":
        dsn = pg_dsn()
        if dsn is None:
            pytest.skip("NETSENTINEL_TEST_PG_DSN が未設定(PostgreSQL の実 DB テストは利用者側で実行)")
        repo = SqlRepository(PostgresConnector(dsn))
        # 毎回まっさらな状態から(テスト専用の DB を指すこと!)
        from netsentinel.storage.sql import SqlRepository as _S  # noqa: F401

        with repo._lock:  # noqa: SLF001
            conn = repo._connection()  # noqa: SLF001
            conn.execute("DROP TABLE IF EXISTS response_audit, response_actions, alerts, health_events, flows, traffic_minutes, runs, schema_migrations CASCADE")
        return repo
    raise AssertionError(kind)


KINDS = ["memory", "sqlite-mem", "sqlite", "postgres"]
