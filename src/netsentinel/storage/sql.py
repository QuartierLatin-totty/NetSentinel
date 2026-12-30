"""SQL の Repository(SQLite と PostgreSQL に共通)。違いは Dialect と Connector に閉じ込めてある。

* ドライバは DB-API(sqlite3 / psycopg)。psycopg は PostgreSQL を使うときだけ import する(標準ライブラリだけで動くため)。
* 接続は 1 本を、ロックで直列化して使う(家庭 LAN の規模では足りる。書き込みはバッチで、別スレッド)。
* 失敗は StorageError に包む。待てば直るもの(接続断・ロック・ディスクの一時的な不足)は retryable=True。
  接続が壊れたら捨てて、次の呼び出しで張り直す(PostgreSQL の再起動から自動で復帰する)。
* SQL に、利用者の入力(アドレス・ポートなど)は、**すべてプレースホルダ**で渡す。文字列連結で作るのは、固定の列名だけ。
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import sqlite3
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Protocol

from netsentinel.core.errors import StorageError
from netsentinel.core.redact import redact_dsn
from netsentinel.core.textutil import ascii_lower
from netsentinel.core.models import (
    PURGE_KINDS,
    TERMINAL_STATUSES,
    ActionRecord,
    Alert,
    AuditEntry,
    Confidence,
    Counters,
    EndReason,
    FlowQuery,
    FlowRecord,
    HealthEvent,
    HostHourRow,
    MAX_SUPPRESSIONS,
    RunInfo,
    SeenRow,
    Suppression,
    TlsRow,
    Severity,
    StorageCounts,
    StorageUsage,
    TcpState,
    TrafficPoint,
    TrafficRow,
)
from netsentinel.storage.memory import UPDATABLE_FIELDS, check_update_fields, clean_text, dump_details, legal_from
from netsentinel.storage.schema import (
    COUNTER_COLUMNS,
    LATEST_VERSION,
    MIGRATION_TABLE,
    MIGRATIONS,
    POSTGRES,
    SQLITE,
    TABLES,
    Dialect,
)

_NS = 1_000_000_000
_SLACK_MAX = 64 * 1024 * 1024  # 上限(max_bytes)の内側に残す余裕(WAL と、満杯のときに削除するための場所)
_PG_ROW_OVERHEAD = 4  # 行ポインタ
_PG_INDEX_ENTRY = 24  # 索引 1 本あたり、1 行のおおよその大きさ
_PG_SAMPLE = 1000  # 1 行の大きさを測る行数
_NO_PAGE_LIMIT = 4294967294  # SQLite の max_page_count の最大値(制限なし)
_ADVISORY_KEY = 0x4E535F4D49  # "NS_MI": migrate の同時実行を防ぐ PostgreSQL の advisory lock
_SQLITE_RETRYABLE = {5, 6, 10, 13, 14}  # BUSY, LOCKED, IOERR, FULL, CANTOPEN(基本コード)

FLOW_COLUMNS = (
    "run_id", "flow_id", "segment", "ip_version", "proto", "vlan", "client_addr", "client_port", "server_addr",
    "server_port", "start_ns", "end_ns", "c2s_packets", "c2s_bytes", "c2s_payload", "s2c_packets", "s2c_bytes",
    "s2c_payload", "c2s_tcp_flags", "s2c_tcp_flags", "syn_count", "fin_count", "rst_count", "anomalous_packets",
    "tcp_state", "midstream", "answered", "end_reason",
)
_FLOW_SELECT = ", ".join(FLOW_COLUMNS)
_FLOW_INSERT = (f"INSERT INTO flows ({_FLOW_SELECT}) VALUES ({', '.join('?' * len(FLOW_COLUMNS))}) "
                "ON CONFLICT (run_id, flow_id, segment) DO NOTHING")
_ACTION_COLUMNS = ("id", "created_ns", "updated_ns", "status", "direction", "addr", "ttl_s", "expires_ns", "source", "detector", "kind",
                   "severity", "alert_ts_ns", "reason", "actor", "error")
_ACTION_SELECT = ", ".join(_ACTION_COLUMNS)
_COUNTER_LIST = ", ".join(COUNTER_COLUMNS)
_TRAFFIC_UPSERT = (
    f"INSERT INTO traffic_minutes (start_s, {_COUNTER_LIST}) VALUES (?, {', '.join('?' * len(COUNTER_COLUMNS))}) "
    f"ON CONFLICT (start_s) DO UPDATE SET " + ", ".join(f"{c} = traffic_minutes.{c} + excluded.{c}" for c in COUNTER_COLUMNS))


class Connector(Protocol):
    dialect: Dialect

    def connect(self) -> Any: ...

    def describe(self) -> str: ...


class SqliteConnector:
    dialect = SQLITE

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000, max_bytes: int = 0) -> None:
        self._path = str(path)
        self._busy_ms = busy_timeout_ms
        self.max_bytes = max_bytes  # 0 = 上限なし
        self.slack_bytes = min(_SLACK_MAX, max_bytes // 16)

    @property
    def path(self) -> str:
        return self._path

    def unlimit_pages(self, conn: sqlite3.Connection) -> None:
        conn.execute(f"PRAGMA max_page_count = {_NO_PAGE_LIMIT}")

    def limit_pages(self, conn: sqlite3.Connection, *, headroom: bool = False) -> None:
        """DB のファイルが上限より大きくならないようにする(容量管理が間に合わないときの、最後の歯止め)。
        headroom=True は削除のとき: 削除にも少しの空きが要るので、余裕の分まで認める。
        すでに上限より大きい DB では、SQLite が「いまの大きさ」に丸める(それ以上は増えない)。"""
        if not self.max_bytes:
            return
        page = int(conn.execute("PRAGMA page_size").fetchone()[0])
        size = self.max_bytes if headroom else self.max_bytes - self.slack_bytes
        conn.execute(f"PRAGMA max_page_count = {max(size // page, 1)}")

    def describe(self) -> str:
        return f"sqlite:{self._path}"

    def connect(self) -> sqlite3.Connection:
        path = self._path
        if path != ":memory:":
            parent = Path(path).parent
            if not parent.is_dir():
                raise StorageError(f"DB の置き場所がありません: {parent}(ディレクトリを作るか、[storage] path を変えてください。"
                                   "保存しないなら backend = \"none\")")
            try:  # 他のユーザーに読ませない(0600)。すでにあれば、そのまま使う
                os.close(os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600))
            except OSError as exc:
                raise StorageError(f"DB ファイルを開けません: {path}: {exc.strerror or exc}") from exc
        try:
            conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=self._busy_ms / 1000)
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(f"PRAGMA busy_timeout = {int(self._busy_ms)}")
            # 作ったばかりの DB だけに効く(テーブルを作る前・WAL にする前)。消した分を、少しずつディスクに返せる形にする
            if conn.execute("PRAGMA page_count").fetchone()[0] == 0:
                conn.execute("PRAGMA auto_vacuum = INCREMENTAL")
            if path != ":memory:":
                self._enable_wal(conn)
                conn.execute("PRAGMA synchronous = NORMAL")
            if self.max_bytes:
                page = int(conn.execute("PRAGMA page_size").fetchone()[0])
                conn.execute(f"PRAGMA journal_size_limit = {self.slack_bytes}")
                conn.execute(f"PRAGMA wal_autocheckpoint = {min(1000, max(self.slack_bytes // page, 32))}")
                self.limit_pages(conn)
        except sqlite3.Error as exc:
            raise StorageError(f"SQLite を開けません: {exc}", retryable=_sqlite_retryable(exc)) from exc
        return conn


    def _enable_wal(self, conn: sqlite3.Connection) -> None:
        """WAL にする。別のプロセスが同時に初期化中だと、busy_timeout を待たずに「locked」で失敗することがある(journal_mode の切り替えの性質)。
        その間は短く待って再試行する(2 つの core・CLI が同時に起動しても、どちらも失敗しない)。"""
        deadline = time.monotonic() + self._busy_ms / 1000
        while True:
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                return
            except sqlite3.OperationalError as exc:
                if not _sqlite_retryable(exc) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)


class PostgresConnector:
    dialect = POSTGRES

    def __init__(self, dsn: str, *, connect_timeout_s: int = 5) -> None:
        self._dsn = dsn
        self._timeout = connect_timeout_s

    def describe(self) -> str:
        return "postgres"  # DSN(パスワードを含みうる)は、ログにも例外にも出さない

    def connect(self) -> Any:
        try:
            import psycopg  # noqa: PLC0415 - PostgreSQL を使うときだけ必要
        except ImportError as exc:
            raise StorageError("PostgreSQL には psycopg(v3)が必要です: pip install 'psycopg[binary]'") from exc
        try:
            return psycopg.connect(self._dsn, autocommit=True, connect_timeout=self._timeout, application_name="netsentinel")
        except Exception as exc:  # noqa: BLE001
            raise StorageError(f"PostgreSQL に接続できません: {_safe_message(exc, self._dsn)}", retryable=True) from exc


def _safe_message(exc: BaseException, secret: str = "") -> str:
    text = str(exc).replace("\n", " ")
    if secret:
        text = text.replace(secret, "<dsn>")
    return redact_dsn(text)


def _sqlite_retryable(exc: BaseException) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if code is not None:
        return (code & 0xFF) in _SQLITE_RETRYABLE
    text = str(exc).lower()
    return any(w in text for w in ("locked", "busy", "disk", "full", "i/o"))


def _file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _retryable(exc: BaseException) -> bool:
    if isinstance(exc, sqlite3.Error):
        return isinstance(exc, sqlite3.OperationalError) and _sqlite_retryable(exc)
    return any(c.__name__ in ("OperationalError", "InterfaceError") for c in type(exc).__mro__)


class SqlRepository:
    def __init__(self, connector: Connector) -> None:
        self._connector = connector
        self._dialect = connector.dialect
        self._lock = threading.RLock()
        self._conn: Any = None
        self._closed = False

    # ---------------------------------------------------------------- 接続・トランザクション
    def _connection(self) -> Any:
        if self._conn is None:
            self._conn = self._connector.connect()
        return self._conn

    def _drop_connection(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001, S110 - すでに壊れている接続の後始末
                pass

    def _run(self, work: Callable[[Any], Any], *, write: bool = True) -> Any:
        """1 つのトランザクションで work(cursor) を実行する。失敗したらロールバックして StorageError。"""
        with self._lock:
            if self._closed:
                raise StorageError("閉じた Repository は使えません")
            conn = self._connection()
            cur = conn.cursor()
            begin = "BEGIN IMMEDIATE" if (write and self._dialect.name == "sqlite") else "BEGIN"
            try:
                cur.execute(begin)
                result = work(cur)
                cur.execute("COMMIT")
                return result
            except StorageError:
                self._rollback(cur)
                raise
            except Exception as exc:  # noqa: BLE001 - ドライバの例外を StorageError にそろえる
                self._rollback(cur)
                retry = _retryable(exc)
                if retry and self._dialect.name == "postgres":
                    self._drop_connection()  # 接続断かもしれない: 次は張り直す
                raise StorageError(f"{self._connector.describe()}: {_safe_message(exc)}", retryable=retry) from exc
            finally:
                try:
                    cur.close()
                except Exception:  # noqa: BLE001, S110
                    pass

    def _rollback(self, cur: Any) -> None:
        try:
            cur.execute("ROLLBACK")
        except Exception:  # noqa: BLE001 - ROLLBACK もできない = 接続が壊れている
            self._drop_connection()

    def _exec(self, cur: Any, sql: str, params: Sequence[Any] = ()) -> Any:
        cur.execute(self._dialect.convert(sql), tuple(clean_text(p) for p in params))
        return cur

    def _many(self, cur: Any, sql: str, rows: Sequence[Sequence[Any]]) -> None:
        cur.executemany(self._dialect.convert(sql), [tuple(clean_text(v) for v in row) for row in rows])

    # ---------------------------------------------------------------- スキーマ
    def _table_exists(self, cur: Any, name: str) -> bool:
        if self._dialect.name == "sqlite":
            return self._exec(cur, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None
        return self._exec(cur, "SELECT to_regclass(?) IS NOT NULL", (name,)).fetchone()[0] is True

    def _applied(self, cur: Any) -> list[tuple[int, str, str]]:
        rows = self._exec(cur, "SELECT version, name, checksum FROM schema_migrations ORDER BY version").fetchall()
        return [(int(v), str(n), str(c)) for v, n, c in rows]

    def schema_version(self) -> int:
        def work(cur: Any) -> int:
            if not self._table_exists(cur, "schema_migrations"):
                return 0
            return max((v for v, _, _ in self._applied(cur)), default=0)

        return int(self._run(work, write=False))

    def migrate(self) -> list[int]:
        d = self._dialect

        def work(cur: Any) -> list[int]:
            if d.name == "postgres":
                self._exec(cur, "SELECT pg_advisory_xact_lock(?)", (_ADVISORY_KEY,))
            self._exec(cur, MIGRATION_TABLE)
            applied = self._applied(cur)
            known = {m.version: m for m in MIGRATIONS}
            newest = max((v for v, _, _ in applied), default=0)
            if newest > LATEST_VERSION:
                raise StorageError(f"DB のスキーマ(version {newest})が、このプログラム(最新 {LATEST_VERSION})より新しいです。"
                                   "プログラムを更新してください(古いプログラムでは触りません)")
            if [v for v, _, _ in applied] != list(range(1, newest + 1)):
                raise StorageError("適用済みの migration に欠けがあります(DB が手で変更された可能性)")
            for version, name, checksum in applied:
                if checksum != known[version].checksum(d):
                    raise StorageError(f"migration {version}({name})のチェックサムが一致しません: 適用済みのスキーマが改変されています")
            done: list[int] = []
            for m in MIGRATIONS:
                if m.version <= newest:
                    continue
                for stmt in m.statements(d):
                    self._exec(cur, stmt)
                self._exec(cur, "INSERT INTO schema_migrations (version, name, checksum, applied_ns) VALUES (?, ?, ?, ?)",
                           (m.version, m.name, m.checksum(d), time.time_ns()))
                done.append(m.version)
            return done

        # スキーマの更新は、上限の歯止めの外で行う: すでに上限より大きい DB で表を作れないと、削除(容量管理)もできないまま止まる
        with self._lock:
            c = self._connector
            limited = isinstance(c, SqliteConnector) and bool(c.max_bytes) and not self._closed
            if limited:
                self._outside_transaction(c.unlimit_pages)  # type: ignore[union-attr]
            try:
                return list(self._run(work))
            finally:
                if limited:
                    self._outside_transaction(c.limit_pages)  # type: ignore[union-attr]

    # ---------------------------------------------------------------- run
    def start_run(self, started_ns: int, iface: str = "", meta: dict | None = None) -> int:
        def work(cur: Any) -> int:
            row = self._exec(cur, "INSERT INTO runs (started_ns, iface, meta) VALUES (?, ?, ?) RETURNING id",
                             (started_ns, iface, json.dumps(meta or {}, sort_keys=True, ensure_ascii=False))).fetchone()
            return int(row[0])

        return int(self._run(work))

    def end_run(self, run_id: int, ended_ns: int, reason: str) -> None:
        def work(cur: Any) -> None:
            n = self._exec(cur, "UPDATE runs SET ended_ns = ?, end_reason = ? WHERE id = ?", (ended_ns, reason, run_id)).rowcount
            if n != 1:
                raise StorageError(f"run {run_id} はありません")

        self._run(work)

    def close_stale_runs(self, now_ns: int) -> int:
        def work(cur: Any) -> int:
            return int(self._exec(cur, "UPDATE runs SET ended_ns = ?, end_reason = 'unclean' WHERE ended_ns IS NULL", (now_ns,)).rowcount)

        return int(self._run(work))

    def runs(self, limit: int = 20) -> list[RunInfo]:
        def work(cur: Any) -> list[RunInfo]:
            rows = self._exec(cur, "SELECT id, started_ns, ended_ns, end_reason, iface, meta FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [RunInfo(int(i), int(s), None if e is None else int(e), str(r), str(f), json.loads(m)) for i, s, e, r, f, m in rows]

        return list(self._run(work, write=False))

    # ---------------------------------------------------------------- 書き込み
    def insert_flows(self, run_id: int, records: Sequence[FlowRecord]) -> int:
        if not records:
            return 0
        rows = [_flow_row(run_id, r) for r in records]

        def work(cur: Any) -> int:
            sql = self._dialect.convert(_FLOW_INSERT)
            n = 0
            for row in rows:  # 1 件ずつ: 行ごとの「新規 / 重複」を、ドライバの違いに依らず正確に数える
                cur.execute(sql, row)
                n += max(cur.rowcount, 0)
            return n

        return int(self._run(work))

    def add_traffic(self, rows: Sequence[TrafficRow]) -> int:
        if not rows:
            return 0
        data = [(r.start_s, *r.counters) for r in rows]

        def work(cur: Any) -> int:
            self._many(cur, _TRAFFIC_UPSERT, data)
            return len(data)

        return int(self._run(work))

    def insert_events(self, run_id: int, events: Sequence[HealthEvent]) -> int:
        if not events:
            return 0
        data = [(run_id, e.ts_ns, int(e.level), e.code, e.message) for e in events]

        def work(cur: Any) -> int:
            self._many(cur, "INSERT INTO health_events (run_id, ts_ns, level, code, message) VALUES (?, ?, ?, ?, ?)", data)
            return len(data)

        return int(self._run(work))

    def insert_alerts(self, run_id: int, alerts: Sequence[Alert]) -> int:
        if not alerts:
            return 0
        data = [(run_id, a.ts_ns, a.detector, a.kind, int(a.severity), a.src, a.dst, a.message, dump_details(a.details), int(a.confidence), a.subject)
                for a in alerts]

        def work(cur: Any) -> int:
            self._many(cur, "INSERT INTO alerts (run_id, ts_ns, detector, kind, severity, src, dst, message, details, confidence, subject) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", data)
            return len(data)

        return int(self._run(work))

    # ---------------------------------------------------------------- 履歴(Step 18)
    def upsert_seen(self, rows: Sequence[SeenRow]) -> int:
        if not rows:
            return 0
        data = [(r.host, r.kind, r.value, r.first_ns, r.last_ns) for r in rows]
        sql = ("INSERT INTO seen_entries (host, kind, value, first_ns, last_ns) VALUES (?, ?, ?, ?, ?) "
               "ON CONFLICT (host, kind, value) DO UPDATE SET "
               "first_ns = CASE WHEN excluded.first_ns < seen_entries.first_ns THEN excluded.first_ns ELSE seen_entries.first_ns END, "
               "last_ns = CASE WHEN excluded.last_ns > seen_entries.last_ns THEN excluded.last_ns ELSE seen_entries.last_ns END")

        def work(cur: Any) -> int:
            self._many(cur, sql, data)
            return len(data)

        return int(self._run(work))

    def query_seen(self, limit: int) -> list[SeenRow]:
        def work(cur: Any) -> list[SeenRow]:
            rows = self._exec(cur, "SELECT host, kind, value, first_ns, last_ns FROM seen_entries ORDER BY last_ns DESC, host, kind, value LIMIT ?",
                              (max(limit, 0),)).fetchall()
            return [SeenRow(str(h), str(k), str(v), int(f), int(la)) for h, k, v, f, la in rows]

        return self._run(work, write=False)  # type: ignore[no-any-return]

    def query_new_seen(self, since_first_ns: int, limit: int, *, host: str | None = None, kind: str | None = None) -> list[SeenRow]:
        where, params = ["first_ns >= ?"], [since_first_ns]
        if host is not None:
            where.append("host = ?")
            params.append(host)  # type: ignore[arg-type]
        if kind is not None:
            where.append("kind = ?")
            params.append(kind)  # type: ignore[arg-type]
        sql = ("SELECT host, kind, value, first_ns, last_ns FROM seen_entries WHERE " + " AND ".join(where)
               + " ORDER BY first_ns DESC, host, kind, value LIMIT ?")

        def work(cur: Any) -> list[SeenRow]:
            rows = self._exec(cur, sql, (*params, max(limit, 0))).fetchall()
            return [SeenRow(str(h), str(k), str(v), int(f), int(la)) for h, k, v, f, la in rows]

        return self._run(work, write=False)  # type: ignore[no-any-return]

    def upsert_tls(self, rows: Sequence[TlsRow]) -> int:
        if not rows:
            return 0
        data = [(r.host, r.ja4, r.sni, r.dst, r.first_ns, r.last_ns, r.count) for r in rows]
        sql = ("INSERT INTO tls_seen (host, ja4, sni, dst, first_ns, last_ns, cnt) VALUES (?, ?, ?, ?, ?, ?, ?) "
               "ON CONFLICT (host, ja4, sni, dst) DO UPDATE SET "
               "first_ns = CASE WHEN excluded.first_ns < tls_seen.first_ns THEN excluded.first_ns ELSE tls_seen.first_ns END, "
               "last_ns = CASE WHEN excluded.last_ns > tls_seen.last_ns THEN excluded.last_ns ELSE tls_seen.last_ns END, "
               "cnt = CASE WHEN excluded.cnt > tls_seen.cnt THEN excluded.cnt ELSE tls_seen.cnt END")

        def work(cur: Any) -> int:
            self._many(cur, sql, data)
            return len(data)

        return int(self._run(work))

    def query_tls(self, limit: int, *, host: str | None = None, ja4: str | None = None, sni: str | None = None) -> list[TlsRow]:
        where, args = [], []
        for col, val in (("host", host), ("ja4", ja4), ("sni", sni)):
            if val is not None:
                where.append(f"{col} = ?")  # col は上の固定の名前だけ
                args.append(val)
        sql = ("SELECT host, ja4, sni, dst, first_ns, last_ns, cnt FROM tls_seen" + (" WHERE " + " AND ".join(where) if where else "")
               + " ORDER BY last_ns DESC, host, ja4, sni, dst LIMIT ?")

        def work(cur: Any) -> list[TlsRow]:
            rows = self._exec(cur, sql, (*args, max(limit, 0))).fetchall()
            return [TlsRow(str(h), str(j), str(s), str(d), int(f), int(la), int(c)) for h, j, s, d, f, la, c in rows]

        return self._run(work, write=False)  # type: ignore[no-any-return]

    def upsert_host_hours(self, rows: Sequence[HostHourRow]) -> int:
        if not rows:
            return 0
        data = [(r.host, r.hour_s, r.ext_out, r.peers) for r in rows]
        sql = ("INSERT INTO host_hours (host, hour_s, ext_out, peers) VALUES (?, ?, ?, ?) "
               "ON CONFLICT (host, hour_s) DO UPDATE SET "
               "ext_out = CASE WHEN excluded.ext_out > host_hours.ext_out THEN excluded.ext_out ELSE host_hours.ext_out END, "
               "peers = CASE WHEN excluded.peers > host_hours.peers THEN excluded.peers ELSE host_hours.peers END")

        def work(cur: Any) -> int:
            self._many(cur, sql, data)
            return len(data)

        return int(self._run(work))

    def query_host_hours(self, since_hour_s: int) -> list[HostHourRow]:
        def work(cur: Any) -> list[HostHourRow]:
            rows = self._exec(cur, "SELECT host, hour_s, ext_out, peers FROM host_hours WHERE hour_s >= ? ORDER BY hour_s, host", (since_hour_s,)).fetchall()
            return [HostHourRow(str(h), int(hs), int(e), int(p)) for h, hs, e, p in rows]

        return self._run(work, write=False)  # type: ignore[no-any-return]

    def _purge_history(self, cutoff_ns: int, limit: int) -> int:
        """「初めて」の記録(last_ns が古いもの)を先に、残りの枠で、終わってから cutoff を過ぎた 1 時間の要約を消す。"""
        cutoff_hour = cutoff_ns // _NS - 3600

        def work(cur: Any) -> int:
            n = max(int(self._exec(cur, "DELETE FROM seen_entries WHERE (host, kind, value) IN (SELECT host, kind, value FROM seen_entries "
                                        "WHERE last_ns < ? ORDER BY last_ns, host, kind, value LIMIT ?)", (cutoff_ns, limit)).rowcount), 0)
            if n < limit and self._table_exists(cur, "tls_seen"):
                n += max(int(self._exec(cur, "DELETE FROM tls_seen WHERE (host, ja4, sni, dst) IN (SELECT host, ja4, sni, dst FROM tls_seen "
                                             "WHERE last_ns < ? ORDER BY last_ns, host, ja4, sni, dst LIMIT ?)", (cutoff_ns, limit - n)).rowcount), 0)
            if n < limit:
                n += max(int(self._exec(cur, "DELETE FROM host_hours WHERE (host, hour_s) IN (SELECT host, hour_s FROM host_hours "
                                             "WHERE hour_s < ? ORDER BY hour_s, host LIMIT ?)", (cutoff_hour, limit - n)).rowcount), 0)
            return n

        return int(self._run(work))

    # ---------------------------------------------------------------- 対応(Step 14)
    def insert_action(self, rec: ActionRecord) -> int:
        def work(cur: Any) -> int:
            row = self._exec(cur, "INSERT INTO response_actions (created_ns, updated_ns, status, direction, addr, ttl_s, expires_ns, source, detector, "
                                  "kind, severity, alert_ts_ns, reason, actor, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                             (rec.created_ns, rec.updated_ns, rec.status, rec.direction, rec.addr, rec.ttl_s, rec.expires_ns, rec.source,
                              rec.detector, rec.kind, rec.severity, rec.alert_ts_ns, rec.reason, rec.actor, rec.error)).fetchone()
            return int(row[0])

        return int(self._run(work))

    def get_action(self, action_id: int) -> ActionRecord | None:
        def work(cur: Any) -> ActionRecord | None:
            row = self._exec(cur, f"SELECT {_ACTION_SELECT} FROM response_actions WHERE id = ?", (action_id,)).fetchone()
            return None if row is None else _action_from_row(row)

        return self._run(work, write=False)  # type: ignore[no-any-return]

    def query_actions(self, statuses: Sequence[str] | None = None, limit: int = 100, *, since_ns: int = 0,
                      addr: str | None = None) -> list[ActionRecord]:
        where, params = ["created_ns >= ?"], [since_ns]
        if statuses is not None:
            if not statuses:
                return []
            where.append("status IN (" + ", ".join("?" * len(statuses)) + ")")
            params += list(statuses)
        if addr is not None:
            where.append("addr = ?")
            params.append(str(ipaddress.ip_address(addr)))
        sql = f"SELECT {_ACTION_SELECT} FROM response_actions WHERE " + " AND ".join(where) + " ORDER BY created_ns DESC, id DESC LIMIT ?"
        params.append(limit)

        def work(cur: Any) -> list[ActionRecord]:
            return [_action_from_row(r) for r in self._exec(cur, sql, params).fetchall()]

        return list(self._run(work, write=False))

    def update_action(self, action_id: int, from_statuses: Sequence[str], status: str, now_ns: int, **fields: object) -> bool:
        check_update_fields(status, fields)
        from_statuses = legal_from(from_statuses, status)  # 不正な遷移は、行を見る前に(呼び出しの誤りとして)拒否する
        if not from_statuses:
            return False
        names = [n for n in UPDATABLE_FIELDS if n in fields]  # 固定の列名だけを SQL に入れる(値はすべてプレースホルダ)
        sets = ", ".join(["status = ?", "updated_ns = ?", *[f"{n} = ?" for n in names]])
        sql = (f"UPDATE response_actions SET {sets} WHERE id = ? AND status IN (" + ", ".join("?" * len(from_statuses)) + ")")
        params = [status, now_ns, *[fields[n] for n in names], action_id, *from_statuses]

        def work(cur: Any) -> bool:
            return int(self._exec(cur, sql, params).rowcount) == 1

        return bool(self._run(work))

    def add_audit(self, entry: AuditEntry) -> int:
        def work(cur: Any) -> int:
            row = self._exec(cur, "INSERT INTO response_audit (ts_ns, action_id, event, actor, detail) VALUES (?, ?, ?, ?, ?) RETURNING id",
                             (entry.ts_ns, entry.action_id, entry.event, entry.actor, dump_details(entry.detail))).fetchone()
            return int(row[0])

        return int(self._run(work))

    def query_audit(self, since_ns: int = 0, limit: int = 100, *, action_id: int | None = None) -> list[AuditEntry]:
        where, params = ["ts_ns >= ?"], [since_ns]
        if action_id is not None:
            where.append("action_id = ?")
            params.append(action_id)
        sql = ("SELECT id, ts_ns, action_id, event, actor, detail FROM response_audit WHERE " + " AND ".join(where)
               + " ORDER BY ts_ns DESC, id DESC LIMIT ?")
        params.append(limit)

        def work(cur: Any) -> list[AuditEntry]:
            return [AuditEntry(int(t), str(e), int(a), str(ac), json.loads(d), int(i))
                    for i, t, a, e, ac, d in self._exec(cur, sql, params).fetchall()]

        return list(self._run(work, write=False))

    # ---------------------------------------------------------------- 読み出し
    def query_flows(self, query: FlowQuery) -> list[FlowRecord]:
        where: list[str] = []
        params: list[Any] = []
        if query.run_id is not None:
            where.append("run_id = ?")
            params.append(query.run_id)
        if query.since_ns is not None:
            where.append("end_ns >= ?")
            params.append(query.since_ns)
        if query.until_ns is not None:
            where.append("end_ns < ?")
            params.append(query.until_ns)
        if query.addr is not None:
            try:
                packed = ipaddress.ip_address(query.addr).packed
            except ValueError as exc:
                raise ValueError(f"IP アドレスとして読めません: {query.addr!r}") from exc
            where.append("(client_addr = ? OR server_addr = ?)")
            params += [packed, packed]
        if query.port is not None:
            where.append("(client_port = ? OR server_port = ?)")
            params += [query.port, query.port]
        if query.proto is not None:
            where.append("proto = ?")
            params.append(query.proto)
        sql = f"SELECT {_FLOW_SELECT} FROM flows" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY end_ns DESC, id DESC LIMIT ?"
        params.append(query.limit)

        def work(cur: Any) -> list[FlowRecord]:
            return [_flow_from_row(r) for r in self._exec(cur, sql, params).fetchall()]

        return list(self._run(work, write=False))

    def query_traffic(self, since_s: int, until_s: int) -> list[TrafficPoint]:
        def work(cur: Any) -> list[TrafficPoint]:
            rows = self._exec(cur, f"SELECT start_s, {_COUNTER_LIST} FROM traffic_minutes WHERE start_s >= ? AND start_s < ? ORDER BY start_s",
                              (since_s, until_s)).fetchall()
            return [TrafficPoint(int(r[0]) * _NS, 60, Counters(*(int(v) for v in r[1:]))) for r in rows]

        return list(self._run(work, write=False))

    def query_events(self, since_ns: int = 0, limit: int = 100) -> list[HealthEvent]:
        def work(cur: Any) -> list[HealthEvent]:
            rows = self._exec(cur, "SELECT ts_ns, level, code, message, run_id FROM health_events WHERE ts_ns >= ? ORDER BY ts_ns DESC, id DESC LIMIT ?",
                              (since_ns, limit)).fetchall()
            return [HealthEvent(int(t), int(lv), str(c), str(m), int(r)) for t, lv, c, m, r in rows]

        return list(self._run(work, write=False))

    def query_alerts(self, since_ns: int = 0, limit: int = 100, *, detector: str | None = None, min_severity: int = 0,
                     addr: str | None = None, kind: str | None = None, text: str | None = None) -> list[Alert]:
        where, params = ["ts_ns >= ?", "severity >= ?"], [since_ns, min_severity]
        if kind is not None:
            where.append("kind = ?")
            params.append(kind)
        if text:
            text = clean_text(text)
            pat = "%" + ascii_lower(text).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(LOWER(message) LIKE ? ESCAPE '\\' OR LOWER(subject) LIKE ? ESCAPE '\\')")
            params += [pat, pat]
        if detector is not None:
            where.append("detector = ?")
            params.append(detector)
        if addr is not None:
            norm = str(ipaddress.ip_address(addr))
            where.append("(src = ? OR dst = ?)")
            params += [norm, norm]
        sql = ("SELECT ts_ns, detector, kind, severity, src, dst, message, details, run_id, confidence, subject FROM alerts WHERE " + " AND ".join(where)
               + " ORDER BY ts_ns DESC, id DESC LIMIT ?")
        params.append(limit)

        def work(cur: Any) -> list[Alert]:
            return [Alert(int(t), str(d), str(k), Severity(int(sv)), str(s), str(ds), str(m), json.loads(js), int(r), Confidence(int(cf)), str(sj))
                    for t, d, k, sv, s, ds, m, js, r, cf, sj in self._exec(cur, sql, params).fetchall()]

        return list(self._run(work, write=False))

    # ---------------------------------------------------------------- 誤検知の抑止(Step 22)
    def add_suppression(self, rec: Suppression) -> int:
        def work(cur: Any) -> int:
            n = int(self._exec(cur, "SELECT COUNT(*) FROM suppressions WHERE expires_ns > ?", (rec.created_ns,)).fetchone()[0])
            if n >= MAX_SUPPRESSIONS:
                return 0  # 上限(下で ValueError にする。work の中の例外は StorageError に包まれるため)
            return int(self._exec(cur, "INSERT INTO suppressions (created_ns, expires_ns, detector, kind, src, dst, subject, reason, actor) "
                                       "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                                  (rec.created_ns, rec.expires_ns, rec.detector, rec.kind, rec.src, rec.dst, rec.subject, rec.reason, rec.actor)).fetchone()[0])

        new_id = int(self._run(work))
        if new_id == 0:
            raise ValueError(f"有効な抑止の規則は、最大 {MAX_SUPPRESSIONS} 件です。不要なものを終わらせてください")
        return new_id

    def query_suppressions(self, now_ns: int, *, active_only: bool = True, limit: int = 1000) -> list[Suppression]:
        where = "WHERE created_ns <= ? AND expires_ns > ? " if active_only else ""
        params: tuple[Any, ...] = ((now_ns, now_ns, max(limit, 0)) if active_only else (max(limit, 0),))

        def work(cur: Any) -> list[Suppression]:
            rows = self._exec(cur, "SELECT id, created_ns, expires_ns, detector, kind, src, dst, subject, reason, actor FROM suppressions "
                                   + where + "ORDER BY id DESC LIMIT ?", params).fetchall()
            return [Suppression(int(i), int(c), int(e), str(d), str(k), str(s), str(ds), str(sj), str(r), str(a)) for i, c, e, d, k, s, ds, sj, r, a in rows]

        return list(self._run(work, write=False))

    def end_suppression(self, suppression_id: int, now_ns: int) -> bool:
        def work(cur: Any) -> bool:
            # 期限を now にする(ただし created より後)。有効なもの(いま期限内)だけが対象
            n = self._exec(cur, "UPDATE suppressions SET expires_ns = CASE WHEN ? > created_ns THEN ? ELSE created_ns + 1 END "
                                "WHERE id = ? AND created_ns <= ? AND expires_ns > ?", (now_ns, now_ns, suppression_id, now_ns, now_ns)).rowcount
            return int(n) > 0

        return bool(self._run(work))

    # ---------------------------------------------------------------- 保存期間
    def purge_batch(self, kind: str, cutoff_ns: int, limit: int) -> int:
        with self._lock:
            self._set_headroom(True)
            try:
                return self._purge_batch(kind, cutoff_ns, limit)
            finally:
                self._set_headroom(False)

    def _set_headroom(self, on: bool) -> None:
        c = self._connector
        if not isinstance(c, SqliteConnector) or not c.max_bytes or self._closed:
            return
        try:
            c.limit_pages(self._connection(), headroom=on)
        except sqlite3.Error as exc:
            raise StorageError(f"{c.describe()}: {_safe_message(exc)}", retryable=_sqlite_retryable(exc)) from exc

    def _purge_batch(self, kind: str, cutoff_ns: int, limit: int) -> int:
        if kind not in PURGE_KINDS:
            raise ValueError(f"kind は {PURGE_KINDS} のいずれか: {kind!r}")
        if limit < 1:
            raise ValueError("limit は 1 以上")
        if kind == "flows":
            sql, params = ("DELETE FROM flows WHERE id IN (SELECT id FROM flows WHERE end_ns < ? ORDER BY end_ns, id LIMIT ?)", (cutoff_ns, limit))
        elif kind == "traffic":
            cutoff_s = -(-cutoff_ns // _NS)  # start_s * 1e9 < cutoff_ns ⇔ start_s < ceil(cutoff_ns / 1e9)
            sql, params = ("DELETE FROM traffic_minutes WHERE start_s IN (SELECT start_s FROM traffic_minutes WHERE start_s < ? ORDER BY start_s LIMIT ?)", (cutoff_s, limit))
        elif kind == "events":
            sql, params = ("DELETE FROM health_events WHERE id IN (SELECT id FROM health_events WHERE ts_ns < ? ORDER BY ts_ns, id LIMIT ?)", (cutoff_ns, limit))
        elif kind == "alerts":
            sql, params = ("DELETE FROM alerts WHERE id IN (SELECT id FROM alerts WHERE ts_ns < ? ORDER BY ts_ns, id LIMIT ?)", (cutoff_ns, limit))
        elif kind == "response":
            return self._purge_response(cutoff_ns, limit)
        elif kind == "history":
            return self._purge_history(cutoff_ns, limit)
        else:
            sql, params = ("DELETE FROM runs WHERE id IN (SELECT id FROM runs WHERE ended_ns IS NOT NULL AND ended_ns < ? "
                           "AND NOT EXISTS (SELECT 1 FROM flows f WHERE f.run_id = runs.id) "
                           "AND NOT EXISTS (SELECT 1 FROM health_events e WHERE e.run_id = runs.id) "
                           "AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.run_id = runs.id) ORDER BY id LIMIT ?)", (cutoff_ns, limit))

        def work(cur: Any) -> int:
            return max(int(self._exec(cur, sql, params).rowcount), 0)

        return int(self._run(work))

    def _purge_response(self, cutoff_ns: int, limit: int) -> int:
        """監査記録を先に(最大 limit 件)、残りの枠で終わった対応を消す。まだ終わっていない対応は消さない。"""
        terminal = ", ".join("?" * len(TERMINAL_STATUSES))

        def work(cur: Any) -> int:
            n = max(int(self._exec(cur, "DELETE FROM response_audit WHERE id IN (SELECT id FROM response_audit WHERE ts_ns < ? ORDER BY ts_ns, id LIMIT ?)",
                                   (cutoff_ns, limit)).rowcount), 0)
            if n < limit:
                n += max(int(self._exec(cur, f"DELETE FROM response_actions WHERE id IN (SELECT id FROM response_actions WHERE updated_ns < ? "
                                             f"AND status IN ({terminal}) ORDER BY updated_ns, id LIMIT ?)",
                                        (cutoff_ns, *TERMINAL_STATUSES, limit - n)).rowcount), 0)
            if n < limit and self._table_exists(cur, "suppressions"):
                n += max(int(self._exec(cur, "DELETE FROM suppressions WHERE id IN (SELECT id FROM suppressions WHERE expires_ns < ? ORDER BY expires_ns, id LIMIT ?)",
                                        (cutoff_ns, limit - n)).rowcount), 0)
            return n

        return int(self._run(work))

    # ---------------------------------------------------------------- 容量(DB ごとの違いは、この節に閉じ込める)
    def _pg_usage(self) -> StorageUsage:
        """PostgreSQL: DELETE してもファイルはすぐに縮まない(autovacuum が再利用する)ので、「生きている行数 × 1 行の大きさ」で見積もる。"""
        def flush(cur: Any) -> bool:
            row = cur.execute("SELECT current_setting('server_version_num')::int >= 150000 AND current_setting('track_counts') = 'on'").fetchone()
            if row[0]:
                cur.execute("SELECT pg_stat_force_next_flush()")  # このトランザクションの終わりに、行数の統計を反映させる
            return bool(row[0])

        with self._lock:
            have_stats = bool(self._run(flush, write=False))

            def work(cur: Any) -> StorageUsage:
                used = allocated = 0
                for table in TABLES:  # table は固定の名前だけ
                    if not self._table_exists(cur, table):
                        continue
                    size, indexes = self._exec(cur, "SELECT pg_total_relation_size(to_regclass(?)), "
                                                    "(SELECT COUNT(*) FROM pg_index WHERE indrelid = to_regclass(?))", (table, table)).fetchone()
                    allocated += int(size)
                    if have_stats:
                        row = self._exec(cur, "SELECT n_live_tup FROM pg_stat_user_tables WHERE relid = to_regclass(?)", (table,)).fetchone()
                        live = int(row[0]) if row else 0
                    else:
                        live = int(self._exec(cur, f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                    if live <= 0:
                        continue
                    width = self._exec(cur, f"SELECT AVG(pg_column_size(s.*)) FROM (SELECT * FROM {table} LIMIT {_PG_SAMPLE}) s").fetchone()[0]
                    used += live * (int(width or 0) + _PG_ROW_OVERHEAD + _PG_INDEX_ENTRY * int(indexes))
                return StorageUsage(used, allocated, None)  # DB は別の機械かもしれないので、空き容量は分からない

            return self._run(work, write=False)  # type: ignore[no-any-return]

    def usage(self) -> StorageUsage:
        c = self._connector
        if not isinstance(c, SqliteConnector):
            return self._pg_usage()

        def work(cur: Any) -> tuple[int, int, int]:
            return tuple(int(cur.execute(f"PRAGMA {n}").fetchone()[0]) for n in ("page_size", "page_count", "freelist_count"))  # type: ignore[return-value]

        page, count, free = self._run(work, write=False)
        used = (count - free) * page
        if c.path == ":memory:":
            return StorageUsage(used, count * page, None)
        allocated = sum(_file_size(f) for f in (c.path, c.path + "-wal"))
        try:
            disk_free: int | None = shutil.disk_usage(os.path.dirname(os.path.abspath(c.path))).free
        except OSError:
            disk_free = None
        return StorageUsage(used, allocated, disk_free)

    def _outside_transaction(self, work: Callable[[Any], None]) -> None:
        """VACUUM など、トランザクションの外で実行する操作。"""
        with self._lock:
            if self._closed:
                raise StorageError("閉じた Repository は使えません")
            conn = self._connection()
            try:
                work(conn)
            except sqlite3.Error as exc:
                raise StorageError(f"{self._connector.describe()}: {_safe_message(exc)}", retryable=_sqlite_retryable(exc)) from exc

    def reclaim_space(self) -> None:
        if self._dialect.name != "sqlite":
            return  # PostgreSQL は autovacuum に任せる

        def work(conn: sqlite3.Connection) -> None:
            conn.execute("PRAGMA incremental_vacuum").fetchall()  # auto_vacuum = INCREMENTAL の DB でだけ、実際に縮む
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()  # 読み手がいれば縮まないだけ(失敗ではない)
            self._connector.limit_pages(conn)  # type: ignore[attr-defined]

        self._outside_transaction(work)

    def _require_sqlite_file(self, what: str) -> str:
        c = self._connector
        if not isinstance(c, SqliteConnector):
            raise StorageError(f"{what}は SQLite の DB が対象です。PostgreSQL では pg_dump / VACUUM FULL を使ってください(docs/storage.md)")
        if c.path == ":memory:":
            raise StorageError(f"メモリ上の DB は{what}の対象ではありません")
        return c.path

    def backup(self, destination: str | os.PathLike[str]) -> None:
        """SQLite のオンラインバックアップ(動いたまま、一貫した写し)。すでにあるファイルは上書きしない。"""
        source = self._require_sqlite_file("バックアップ")
        if not os.path.exists(source):
            raise StorageError(f"DB がありません: {source}")
        dest = os.fspath(destination)
        try:
            os.close(os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))  # 写しも、他のユーザーに読ませない
        except FileExistsError as exc:
            raise StorageError(f"すでにあります(上書きしません): {dest}") from exc
        except OSError as exc:
            raise StorageError(f"写しを作れません: {dest}: {exc.strerror or exc}") from exc

        def work(conn: sqlite3.Connection) -> None:
            target = sqlite3.connect(dest)
            try:
                conn.backup(target)
            finally:
                target.close()

        try:
            self._outside_transaction(work)
        except BaseException:
            os.unlink(dest)  # 中途半端な写しを残さない
            raise

    def compact(self) -> None:
        """ファイルを作り直して小さくし、以後は少しずつ返せる形にする。作り直しの間は、同じ大きさほどの空きが要る。
        ほかに開いている利用者(サービス)がいると失敗する。"""
        self._require_sqlite_file("作り直し")

        def work(conn: sqlite3.Connection) -> None:
            busy = "DB を使っているものがあります。サービス(と、DB を開いているほかの操作)を止めてから実行してください"
            try:
                mode = conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0]  # WAL のままでは auto_vacuum を変えられない
            except sqlite3.OperationalError as exc:
                if not _sqlite_retryable(exc):
                    raise
                raise StorageError(busy, retryable=True) from exc
            if str(mode).lower() != "delete":
                raise StorageError(busy, retryable=True)
            try:
                self._connector.unlimit_pages(conn)  # type: ignore[attr-defined]
                conn.execute("PRAGMA auto_vacuum = INCREMENTAL")
                conn.execute("VACUUM")
            finally:
                conn.execute("PRAGMA journal_mode = WAL")
                self._connector.limit_pages(conn)  # type: ignore[attr-defined]

        self._outside_transaction(work)

    def counts(self) -> StorageCounts:
        def work(cur: Any) -> StorageCounts:
            if not self._table_exists(cur, "schema_migrations"):
                return StorageCounts()

            def n(table: str) -> int:
                return int(self._exec(cur, f"SELECT COUNT(*) FROM {table}").fetchone()[0])  # table は固定の名前だけ

            ver = max((v for v, _, _ in self._applied(cur)), default=0)
            return StorageCounts(n("runs"), n("flows"), n("traffic_minutes"), n("health_events"), ver, n("alerts") if ver >= 2 else 0,
                                 n("response_actions") if ver >= 3 else 0, n("seen_entries") if ver >= 5 else 0, n("host_hours") if ver >= 5 else 0, n("tls_seen") if ver >= 6 else 0)

        return self._run(work, write=False)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._drop_connection()


def _action_from_row(row: Sequence[Any]) -> ActionRecord:
    i, c, u, st, di, ad, ttl, ex, so, de, ki, sv, at, re, ac, er = row
    return ActionRecord(int(i), int(c), int(u), str(st), str(di), str(ad), int(ttl), int(ex), str(so), str(de), str(ki), int(sv), int(at),
                        str(re), str(ac), str(er))


def _flow_row(run_id: int, r: FlowRecord) -> tuple[Any, ...]:
    return (run_id, r.flow_id, r.segment, r.ip_version, r.proto, r.vlan, r.client_addr, r.client_port, r.server_addr, r.server_port,
            r.start_ns, r.end_ns, r.c2s_packets, r.c2s_bytes, r.c2s_payload, r.s2c_packets, r.s2c_bytes, r.s2c_payload,
            r.c2s_tcp_flags, r.s2c_tcp_flags, r.syn_count, r.fin_count, r.rst_count, r.anomalous_packets,
            int(r.tcp_state), int(r.midstream), int(r.answered), None if r.end_reason is None else int(r.end_reason))


def _flow_from_row(row: Sequence[Any]) -> FlowRecord:
    v = list(row)
    return FlowRecord(
        flow_id=int(v[1]), segment=int(v[2]), ip_version=int(v[3]), proto=int(v[4]), vlan=int(v[5]),
        client_addr=bytes(v[6]), client_port=int(v[7]), server_addr=bytes(v[8]), server_port=int(v[9]),
        start_ns=int(v[10]), end_ns=int(v[11]), c2s_packets=int(v[12]), c2s_bytes=int(v[13]), c2s_payload=int(v[14]),
        s2c_packets=int(v[15]), s2c_bytes=int(v[16]), s2c_payload=int(v[17]), c2s_tcp_flags=int(v[18]), s2c_tcp_flags=int(v[19]),
        syn_count=int(v[20]), fin_count=int(v[21]), rst_count=int(v[22]), anomalous_packets=int(v[23]),
        tcp_state=TcpState(int(v[24])), midstream=bool(v[25]), answered=bool(v[26]),
        end_reason=None if v[27] is None else EndReason(int(v[27])))
