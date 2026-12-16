"""メモリ上の Repository(テスト・`storage.backend = "memory"` 用)。再起動すると消える。

SQL 実装と同じ契約(重複の無視、分の加算、並び順、消し方)を、別の方法で実装している。両方に同じ契約テストを当てることで、
どちらかの取り違えを見つける(独立した 2 つの実装が、互いの検算になる)。
"""

from __future__ import annotations

import ipaddress
import json
import threading
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from netsentinel.core.errors import StorageError
from netsentinel.core.models import (
    ALLOWED_TRANSITIONS,
    PURGE_KINDS,
    TERMINAL_STATUSES,
    ActionRecord,
    Alert,
    AuditEntry,
    Confidence,
    Counters,
    FlowQuery,
    FlowRecord,
    HealthEvent,
    RunInfo,
    Severity,
    StorageCounts,
    TrafficPoint,
    TrafficRow,
)
from netsentinel.storage.schema import LATEST_VERSION

_NS = 1_000_000_000


def packed_addr(text: str) -> bytes:
    try:
        return ipaddress.ip_address(text).packed
    except ValueError as exc:
        raise ValueError(f"IP アドレスとして読めません: {text!r}") from exc


def dump_details(details: dict[str, Any]) -> str:
    """アラートの根拠(details)を JSON 文字列に(SQL 実装と同じ形)。"""
    return json.dumps(details, sort_keys=True, ensure_ascii=False, default=str)


UPDATABLE_FIELDS = ("expires_ns", "ttl_s", "actor", "error", "reason")


def legal_from(from_statuses: Sequence[str], new: str) -> list[str]:
    """from_statuses のうち、new へ変えてよいもの。1 つも無ければ、呼び出しの誤り(ValueError)。空の指定は「何にも一致しない」。
    (一部が不可でも、可のものだけで比べる: 「approved か failed なら applied に」のような指定が、approved の行にだけ効く。)"""
    ok = [old for old in from_statuses if new in ALLOWED_TRANSITIONS.get(old, ())]
    if from_statuses and not ok:
        raise ValueError(f"対応の状態を {list(from_statuses)} → {new} には変えられません")
    return ok


def check_update_fields(status: str, fields: dict[str, object]) -> None:
    """update_action の引数の検査(memory と SQL で同じ)。"""
    bad = sorted(set(fields) - set(UPDATABLE_FIELDS))
    if bad:
        raise ValueError(f"update_action で変えられない項目です: {bad}")
    if status not in ALLOWED_TRANSITIONS:
        raise ValueError(f"status が不正です: {status!r}")


class MemoryRepository:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._runs: dict[int, dict[str, Any]] = {}
        self._flows: dict[tuple[int, int, int], tuple[int, FlowRecord]] = {}  # (run, flow_id, segment) → (連番, 記録)
        self._traffic: dict[int, Counters] = {}
        self._events: list[tuple[int, HealthEvent]] = []
        self._alerts: list[tuple[int, Alert, str]] = []  # (連番, アラート, details の JSON) — SQL 実装と同じく、JSON を通して保存する
        self._actions: dict[int, ActionRecord] = {}
        self._audit: list[AuditEntry] = []
        self._seq = 0
        self._version = 0
        self._closed = False

    def _check(self) -> None:
        if self._closed:
            raise StorageError("閉じた Repository は使えません")

    def _next(self) -> int:
        self._seq += 1
        return self._seq

    # ---- スキーマ ----
    def migrate(self) -> list[int]:
        with self._lock:
            self._check()
            applied = list(range(self._version + 1, LATEST_VERSION + 1))
            self._version = LATEST_VERSION
            return applied

    def schema_version(self) -> int:
        return self._version

    # ---- run ----
    def start_run(self, started_ns: int, iface: str = "", meta: dict | None = None) -> int:
        with self._lock:
            self._check()
            rid = self._next()
            self._runs[rid] = {"started_ns": started_ns, "ended_ns": None, "reason": "", "iface": iface, "meta": dict(meta or {})}
            return rid

    def end_run(self, run_id: int, ended_ns: int, reason: str) -> None:
        with self._lock:
            self._check()
            if run_id not in self._runs:
                raise StorageError(f"run {run_id} はありません")
            self._runs[run_id].update(ended_ns=ended_ns, reason=reason)

    def close_stale_runs(self, now_ns: int) -> int:
        with self._lock:
            self._check()
            n = 0
            for r in self._runs.values():
                if r["ended_ns"] is None:
                    r.update(ended_ns=now_ns, reason="unclean")
                    n += 1
            return n

    def runs(self, limit: int = 20) -> list[RunInfo]:
        with self._lock:
            self._check()
            ids = sorted(self._runs, reverse=True)[:limit]
            return [RunInfo(i, r["started_ns"], r["ended_ns"], r["reason"], r["iface"], dict(r["meta"]))
                    for i in ids for r in (self._runs[i],)]

    # ---- 書き込み ----
    def insert_flows(self, run_id: int, records: Sequence[FlowRecord]) -> int:
        with self._lock:
            self._check()
            if run_id not in self._runs:
                raise StorageError(f"run {run_id} はありません")
            n = 0
            for rec in records:
                key = (run_id, rec.flow_id, rec.segment)
                if key not in self._flows:
                    self._flows[key] = (self._next(), rec)
                    n += 1
            return n

    def add_traffic(self, rows: Sequence[TrafficRow]) -> int:
        with self._lock:
            self._check()
            for row in rows:
                cur = self._traffic.get(row.start_s)
                self._traffic[row.start_s] = row.counters if cur is None else cur.plus(row.counters)
            return len(rows)

    def insert_events(self, run_id: int, events: Sequence[HealthEvent]) -> int:
        with self._lock:
            self._check()
            if run_id not in self._runs:
                raise StorageError(f"run {run_id} はありません")
            for ev in events:
                self._events.append((self._next(), HealthEvent(ev.ts_ns, ev.level, ev.code, ev.message, run_id)))
            return len(events)

    def insert_alerts(self, run_id: int, alerts: Sequence[Alert]) -> int:
        with self._lock:
            self._check()
            if run_id not in self._runs:
                raise StorageError(f"run {run_id} はありません")
            for a in alerts:
                self._alerts.append((self._next(), replace(a, run_id=run_id, severity=Severity(int(a.severity)), confidence=Confidence(int(a.confidence))), dump_details(a.details)))
            return len(alerts)

    # ---- 対応(Step 14) ----
    def insert_action(self, rec: ActionRecord) -> int:
        with self._lock:
            self._check()
            aid = self._next()
            self._actions[aid] = replace(rec, id=aid)
            return aid

    def get_action(self, action_id: int) -> ActionRecord | None:
        with self._lock:
            self._check()
            return self._actions.get(action_id)

    def query_actions(self, statuses: Sequence[str] | None = None, limit: int = 100, *, since_ns: int = 0,
                      addr: str | None = None) -> list[ActionRecord]:
        norm = str(ipaddress.ip_address(addr)) if addr is not None else None
        with self._lock:
            self._check()
            hits = [a for a in self._actions.values() if a.created_ns >= since_ns and (statuses is None or a.status in statuses)
                    and (norm is None or a.addr == norm)]
            hits.sort(key=lambda a: (a.created_ns, a.id), reverse=True)
            return hits[:limit]

    def update_action(self, action_id: int, from_statuses: Sequence[str], status: str, now_ns: int, **fields: object) -> bool:
        check_update_fields(status, fields)
        allowed = legal_from(from_statuses, status)
        with self._lock:
            self._check()
            cur = self._actions.get(action_id)
            if cur is None or cur.status not in allowed:
                return False
            self._actions[action_id] = replace(cur, status=status, updated_ns=now_ns, **fields)  # type: ignore[arg-type]
            return True

    def add_audit(self, entry: AuditEntry) -> int:
        with self._lock:
            self._check()
            aid = self._next()
            self._audit.append(replace(entry, id=aid, detail=json.loads(dump_details(entry.detail))))
            return aid

    def query_audit(self, since_ns: int = 0, limit: int = 100, *, action_id: int | None = None) -> list[AuditEntry]:
        with self._lock:
            self._check()
            hits = [e for e in self._audit if e.ts_ns >= since_ns and (action_id is None or e.action_id == action_id)]
            hits.sort(key=lambda e: (e.ts_ns, e.id), reverse=True)
            return hits[:limit]

    # ---- 読み出し ----
    def query_flows(self, query: FlowQuery) -> list[FlowRecord]:
        addr = packed_addr(query.addr) if query.addr is not None else None
        with self._lock:
            self._check()
            hits = []
            for (run, _fid, _seg), (seq, r) in self._flows.items():
                if query.run_id is not None and run != query.run_id:
                    continue
                if query.since_ns is not None and r.end_ns < query.since_ns:
                    continue
                if query.until_ns is not None and r.end_ns >= query.until_ns:
                    continue
                if addr is not None and addr not in (r.client_addr, r.server_addr):
                    continue
                if query.port is not None and query.port not in (r.client_port, r.server_port):
                    continue
                if query.proto is not None and r.proto != query.proto:
                    continue
                hits.append((r.end_ns, seq, r))
            hits.sort(key=lambda t: (t[0], t[1]), reverse=True)
            return [r for _, _, r in hits[: query.limit]]

    def query_traffic(self, since_s: int, until_s: int) -> list[TrafficPoint]:
        with self._lock:
            self._check()
            return [TrafficPoint(s * _NS, 60, c) for s, c in sorted(self._traffic.items()) if since_s <= s < until_s]

    def query_events(self, since_ns: int = 0, limit: int = 100) -> list[HealthEvent]:
        with self._lock:
            self._check()
            hits = sorted(((ev.ts_ns, seq, ev) for seq, ev in self._events if ev.ts_ns >= since_ns), key=lambda t: (t[0], t[1]), reverse=True)
            return [ev for _, _, ev in hits[:limit]]

    def query_alerts(self, since_ns: int = 0, limit: int = 100, *, detector: str | None = None, min_severity: int = 0,
                     addr: str | None = None) -> list[Alert]:
        norm = str(ipaddress.ip_address(addr)) if addr is not None else None
        with self._lock:
            self._check()
            hits = [(a.ts_ns, seq, a, js) for seq, a, js in self._alerts
                    if a.ts_ns >= since_ns and (detector is None or a.detector == detector) and int(a.severity) >= min_severity
                    and (norm is None or norm in (a.src, a.dst))]
            hits.sort(key=lambda t: (t[0], t[1]), reverse=True)
            return [replace(a, details=json.loads(js)) for _, _, a, js in hits[:limit]]

    # ---- 保存期間 ----
    def purge_batch(self, kind: str, cutoff_ns: int, limit: int) -> int:
        if kind not in PURGE_KINDS:
            raise ValueError(f"kind は {PURGE_KINDS} のいずれか: {kind!r}")
        if limit < 1:
            raise ValueError("limit は 1 以上")
        with self._lock:
            self._check()
            if kind == "flows":
                old = sorted(((r.end_ns, seq, k) for k, (seq, r) in self._flows.items() if r.end_ns < cutoff_ns))[:limit]
                for _, _, k in old:
                    del self._flows[k]
            elif kind == "traffic":
                old = sorted(s for s in self._traffic if s * _NS < cutoff_ns)[:limit]
                for s in old:
                    del self._traffic[s]
            elif kind == "events":
                old = sorted(((ev.ts_ns, seq) for seq, ev in self._events if ev.ts_ns < cutoff_ns))[:limit]
                gone = {seq for _, seq in old}
                self._events = [(s, ev) for s, ev in self._events if s not in gone]
            elif kind == "alerts":
                old = sorted(((a.ts_ns, seq) for seq, a, _ in self._alerts if a.ts_ns < cutoff_ns))[:limit]
                gone = {seq for _, seq in old}
                self._alerts = [t for t in self._alerts if t[0] not in gone]
            elif kind == "response":
                old_audit = sorted(((e.ts_ns, e.id) for e in self._audit if e.ts_ns < cutoff_ns))[:limit]
                gone = {i for _, i in old_audit}
                self._audit = [e for e in self._audit if e.id not in gone]
                room = limit - len(old_audit)
                old_act = (sorted(((a.updated_ns, a.id) for a in self._actions.values()
                                   if a.status in TERMINAL_STATUSES and a.updated_ns < cutoff_ns))[:room] if room > 0 else [])
                for _, i in old_act:
                    del self._actions[i]
                old = old_audit + old_act
            else:
                used = {k[0] for k in self._flows} | {ev.run_id for _, ev in self._events} | {a.run_id for _, a, _ in self._alerts}
                old = sorted(i for i, r in self._runs.items() if r["ended_ns"] is not None and r["ended_ns"] < cutoff_ns and i not in used)[:limit]
                for i in old:
                    del self._runs[i]
            return len(old)

    def counts(self) -> StorageCounts:
        with self._lock:
            self._check()
            return StorageCounts(len(self._runs), len(self._flows), len(self._traffic), len(self._events), self._version, len(self._alerts), len(self._actions))

    def close(self) -> None:
        self._closed = True
