"""スキーマとマイグレーション(バージョン付きの SQL)。

ルール(改ざん・取り違えを防ぐ):
  * 適用済みの migration の SQL は **変えない**。変更は、新しい version を足して行う(チェックサムで検出する)。
  * DB の version が、このプログラムの知っている最新より **新しい** なら、何もせず拒否する(古いプログラムで新しい
    スキーマを壊さない)。
  * 各 migration は 1 つのトランザクションで適用する(途中で失敗したら、そこまでの変更は残らない)。PostgreSQL では、
    複数の core が同時に migrate しないよう、advisory lock を取る。
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from netsentinel.core.models import Counters


@dataclass(frozen=True, slots=True)
class Dialect:
    name: str  # "sqlite" | "postgres"
    pk: str  # 自動採番の主キー
    blob: str
    big: str = "BIGINT"

    def convert(self, sql: str) -> str:
        """SQL は `?` のプレースホルダで書く。PostgreSQL のドライバ(psycopg)は `%s`。"""
        if self.name == "postgres":
            if "%" in sql:
                raise ValueError("SQL に % を含められません")
            return sql.replace("?", "%s")
        return sql


SQLITE = Dialect("sqlite", "INTEGER PRIMARY KEY AUTOINCREMENT", "BLOB")
POSTGRES = Dialect("postgres", "BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY", "BYTEA")

COUNTER_COLUMNS = Counters._fields


def _v1(d: Dialect) -> list[str]:
    big = d.big
    counters = ",\n    ".join(f"{name} {big} NOT NULL DEFAULT 0" for name in COUNTER_COLUMNS)
    return [
        f"""CREATE TABLE runs (
    id {d.pk},
    started_ns {big} NOT NULL,
    ended_ns {big},
    end_reason TEXT NOT NULL DEFAULT '',
    iface TEXT NOT NULL DEFAULT '',
    meta TEXT NOT NULL DEFAULT '{{}}'
)""",
        f"""CREATE TABLE flows (
    id {d.pk},
    run_id {big} NOT NULL REFERENCES runs(id),
    flow_id {big} NOT NULL,
    segment INTEGER NOT NULL,
    ip_version SMALLINT NOT NULL,
    proto SMALLINT NOT NULL,
    vlan INTEGER NOT NULL,
    client_addr {d.blob} NOT NULL,
    client_port INTEGER NOT NULL,
    server_addr {d.blob} NOT NULL,
    server_port INTEGER NOT NULL,
    start_ns {big} NOT NULL,
    end_ns {big} NOT NULL,
    c2s_packets {big} NOT NULL,
    c2s_bytes {big} NOT NULL,
    c2s_payload {big} NOT NULL,
    s2c_packets {big} NOT NULL,
    s2c_bytes {big} NOT NULL,
    s2c_payload {big} NOT NULL,
    c2s_tcp_flags INTEGER NOT NULL,
    s2c_tcp_flags INTEGER NOT NULL,
    syn_count INTEGER NOT NULL,
    fin_count INTEGER NOT NULL,
    rst_count INTEGER NOT NULL,
    anomalous_packets INTEGER NOT NULL,
    tcp_state SMALLINT NOT NULL,
    midstream SMALLINT NOT NULL,
    answered SMALLINT NOT NULL,
    end_reason SMALLINT,
    UNIQUE (run_id, flow_id, segment)
)""",
        "CREATE INDEX idx_flows_end ON flows (end_ns)",
        "CREATE INDEX idx_flows_client ON flows (client_addr)",
        "CREATE INDEX idx_flows_server ON flows (server_addr)",
        f"""CREATE TABLE traffic_minutes (
    start_s {big} PRIMARY KEY,
    {counters}
)""",
        f"""CREATE TABLE health_events (
    id {d.pk},
    run_id {big} NOT NULL REFERENCES runs(id),
    ts_ns {big} NOT NULL,
    level SMALLINT NOT NULL,
    code TEXT NOT NULL,
    message TEXT NOT NULL
)""",
        "CREATE INDEX idx_events_ts ON health_events (ts_ns)",
    ]


def _v2(d: Dialect) -> list[str]:
    """検知のアラート(Step 13)。"""
    big = d.big
    return [
        f"""CREATE TABLE alerts (
    id {d.pk},
    run_id {big} NOT NULL REFERENCES runs(id),
    ts_ns {big} NOT NULL,
    detector TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity SMALLINT NOT NULL,
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    message TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{{}}'
)""",
        "CREATE INDEX idx_alerts_ts ON alerts (ts_ns)",
    ]


def _v3(d: Dialect) -> list[str]:
    """対応(Step 14): 遮断の記録と、追記だけの監査記録。DB の制約でも、状態・向きの値を縛っておく(手で書き換えられても不正値は入らない)。"""
    big = d.big
    return [
        f"""CREATE TABLE response_actions (
    id {d.pk},
    created_ns {big} NOT NULL,
    updated_ns {big} NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired','applied','failed','removing','removed','dry_run')),
    direction TEXT NOT NULL CHECK (direction IN ('in','out')),
    addr TEXT NOT NULL,
    ttl_s INTEGER NOT NULL CHECK (ttl_s > 0),
    expires_ns {big} NOT NULL DEFAULT 0,
    source TEXT NOT NULL CHECK (source IN ('alert','manual')),
    detector TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT '',
    severity SMALLINT NOT NULL DEFAULT 0,
    alert_ts_ns {big} NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT ''
)""",
        "CREATE INDEX idx_actions_status ON response_actions (status)",
        "CREATE INDEX idx_actions_created ON response_actions (created_ns)",
        "CREATE INDEX idx_actions_addr ON response_actions (addr)",
        f"""CREATE TABLE response_audit (
    id {d.pk},
    ts_ns {big} NOT NULL,
    action_id {big} NOT NULL DEFAULT 0,
    event TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '{{}}'
)""",
        "CREATE INDEX idx_audit_ts ON response_audit (ts_ns)",
        "CREATE INDEX idx_audit_action ON response_audit (action_id)",
    ]


def _v4(d: Dialect) -> list[str]:
    """アラートの信頼度と対象(Step 16)。既存の行は「中」「対象なし」として読める(既定値)。適用済みの migration は書き換えない。"""
    return [
        "ALTER TABLE alerts ADD COLUMN confidence SMALLINT NOT NULL DEFAULT 2",
        "ALTER TABLE alerts ADD COLUMN subject TEXT NOT NULL DEFAULT ''",
    ]


def _v5(d: Dialect) -> list[str]:
    """「初めて」の記録と、ホストごとの 1 時間の要約(Step 18)。どちらも、再起動をまたいで「初めて」「普段」を覚えておくための表。"""
    big = d.big
    return [
        f"""CREATE TABLE seen_entries (
    host TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    first_ns {big} NOT NULL,
    last_ns {big} NOT NULL,
    PRIMARY KEY (host, kind, value)
)""",
        "CREATE INDEX idx_seen_last ON seen_entries (last_ns)",
        f"""CREATE TABLE host_hours (
    host TEXT NOT NULL,
    hour_s {big} NOT NULL,
    ext_out {big} NOT NULL,
    peers INTEGER NOT NULL,
    PRIMARY KEY (host, hour_s)
)""",
        "CREATE INDEX idx_hours_hour ON host_hours (hour_s)",
    ]


def _v6(d: Dialect) -> list[str]:
    """TLS クライアントの記録(Step 20): (ホスト, JA4, SNI, 宛先)ごとの初回・最終・回数。SNI は閲覧の傾向が分かる情報なので、
    保存期間(retention.history_days)と保存の無効化(storage.store_history)は、Step 18 の履歴と同じ設定で効く。"""
    big = d.big
    return [
        f"""CREATE TABLE tls_seen (
    host TEXT NOT NULL,
    ja4 TEXT NOT NULL,
    sni TEXT NOT NULL,
    dst TEXT NOT NULL,
    first_ns {big} NOT NULL,
    last_ns {big} NOT NULL,
    cnt {big} NOT NULL,
    PRIMARY KEY (host, ja4, sni, dst)
)""",
        "CREATE INDEX idx_tls_last ON tls_seen (last_ns)",
        "CREATE INDEX idx_tls_ja4 ON tls_seen (ja4, last_ns)",
    ]


def _v7(d: Dialect) -> list[str]:
    """誤検知の抑止の規則(Step 22): 人が CLI で作る、期限つきの規則。終わらせた規則も、期限を now にして残す(あとから見られる)。"""
    big = d.big
    return [
        f"""CREATE TABLE suppressions (
    id {d.pk},
    created_ns {big} NOT NULL,
    expires_ns {big} NOT NULL,
    detector TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    src TEXT NOT NULL DEFAULT '',
    dst TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT ''
)""",
        "CREATE INDEX idx_suppress_expires ON suppressions (expires_ns)",
    ]


@dataclass(frozen=True, slots=True)
class Migration:
    version: int
    name: str
    build: object  # Callable[[Dialect], list[str]]

    def statements(self, dialect: Dialect) -> list[str]:
        return self.build(dialect)  # type: ignore[operator]

    def checksum(self, dialect: Dialect) -> str:
        text = "\n;\n".join(self.statements(dialect))
        return hashlib.sha256(text.encode("utf-8")).hexdigest()


MIGRATIONS: tuple[Migration, ...] = (Migration(1, "initial", _v1), Migration(2, "alerts", _v2), Migration(3, "response", _v3), Migration(4, "alert_evidence", _v4), Migration(5, "history", _v5), Migration(6, "tls_clients", _v6), Migration(7, "suppressions", _v7))
LATEST_VERSION = MIGRATIONS[-1].version
assert [m.version for m in MIGRATIONS] == list(range(1, LATEST_VERSION + 1))

MIGRATION_TABLE = """CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_ns BIGINT NOT NULL
)"""


# このプログラムが作るテーブル(名前は固定。容量の計算と、テストの後片付けに使う)
TABLES = ("schema_migrations", *(m[1] for mig in MIGRATIONS for s in mig.statements(SQLITE) if (m := re.match(r"\s*CREATE TABLE (\w+)", s))))
