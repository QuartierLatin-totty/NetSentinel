"""エンドポイントの本体。HTTP(ソケット・ヘッダ)を知らない: (パス, クエリ) → (状態, JSON のバイト列)。

すべて読み取り専用(GET)。保存した履歴は Repository(core の Protocol)経由で読み、live の状態は SnapshotHub と
FlowTable の上位だけ(全フローを走査するので、結果を短く使い回す)。
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from netsentinel.api.hub import SnapshotHub, dumps
from netsentinel.api.params import ApiHttpError, p_choice, p_int, p_ip, p_resolution, p_time, parse_query
from netsentinel.core.errors import StorageError
from netsentinel.core.interfaces import Repository
from netsentinel.core.models import ACTION_STATUSES, Alert, Counters, FlowQuery, FlowRecord, HealthEvent, HealthLevel, RunInfo

API_VERSION = 1
MAX_FLOW_WINDOW = 9_999  # offset + limit の上限(Repository の 1 回の取得上限 10,000 に、「まだあるか」の 1 件を足せる)
MAX_TRAFFIC_POINTS = 5_000
ACTIVE_TTL_S = 1.0
COUNTS_TTL_S = 30.0
ACTIVE_MAX = 100


@dataclass
class ApiContext:
    hub: SnapshotHub
    repo: Repository | None = None
    active_flows: Callable[[int, str], list[FlowRecord]] = lambda n, by: []  # noqa: E731 - いまのフロー表の上位(Service が lock つきで渡す)
    status: Callable[[], dict[str, Any]] = lambda: {}  # noqa: E731
    recent_alerts: Callable[[int], list[Alert]] = lambda n: []  # noqa: E731 - 検知の、メモリにある直近のアラート(新しい順)。保存が無いときの代わり
    detect_enabled: bool = False
    response_repo: Repository | None = None  # 対応(Step 14)の記録の置き場所(保存先が無いときの dry_run は、メモリ)。None = 対応は無効
    api_stats: Callable[[], dict[str, Any]] = lambda: {}  # noqa: E731 - サーバが起動時に設定する
    clock_ns: Callable[[], int] = time.time_ns
    mono: Callable[[], float] = time.monotonic
    _cache: dict[Any, tuple[float, Any]] = field(default_factory=dict)
    _cache_lock: threading.Lock = field(default_factory=threading.Lock)

    def cached(self, key: Any, ttl: float, fn: Callable[[], Any]) -> Any:
        """短い間だけ結果を使い回す(認証済みのクライアントが連打しても、解析スレッドの lock を取り続けない)。"""
        now = self.mono()
        with self._cache_lock:
            hit = self._cache.get(key)
            if hit is not None and now - hit[0] < ttl:
                return hit[1]
        value = fn()
        with self._cache_lock:
            self._cache[key] = (self.mono(), value)
        return value


Response = tuple[int, bytes]


def _json(obj: Any, status: int = 200) -> Response:
    return status, dumps(obj)


def _need_repo(ctx: ApiContext) -> Repository:
    if ctx.repo is None:
        raise ApiHttpError(404, "storage_disabled", "保存(DB)が無効なので、履歴は使えません(設定の [storage] backend)")
    return ctx.repo


# ---------------------------------------------------------------- live
def h_status(ctx: ApiContext, query: str) -> Response:
    parse_query(query, {})
    age = ctx.hub.age_s()
    return _json({"api_version": API_VERSION, **ctx.status(), "snapshot": {"seq": ctx.hub.seq, "age_s": None if age is None else round(age, 3)},
                  "api": ctx.api_stats()})


def h_snapshot(ctx: ApiContext, query: str) -> Response:
    parse_query(query, {})
    built = ctx.hub.latest()
    if built is None:
        raise ApiHttpError(503, "no_snapshot", "まだ最初のスナップショットができていません(起動直後です)。少し待ってください")
    return 200, built[2]


def h_health(ctx: ApiContext, query: str) -> Response:
    parse_query(query, {})
    built = ctx.hub.latest()
    if built is None:
        raise ApiHttpError(503, "no_snapshot", "まだ最初のスナップショットができていません(起動直後です)。少し待ってください")
    return _json({"seq": built[0], "time": built[1]["time"], "health": built[1]["health"]})


def h_active_flows(ctx: ApiContext, query: str) -> Response:
    q = parse_query(query, {"limit": p_int(1, ACTIVE_MAX), "sort": p_choice("bytes", "packets", "syn")})
    limit, by = q.get("limit", 20), q.get("sort", "bytes")
    flows = ctx.cached(("active", limit, by), ACTIVE_TTL_S, lambda: ctx.active_flows(limit, by))
    return _json({"sort": by, "limit": limit, "flows": [f.to_dict() for f in flows]})


# ---------------------------------------------------------------- 履歴(DB)
def h_flows(ctx: ApiContext, query: str) -> Response:
    repo = _need_repo(ctx)
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "until": p_time(now), "addr": p_ip, "port": p_int(0, 65535), "proto": p_int(0, 255),
                            "run_id": p_int(1, 2**62), "limit": p_int(1, 1000), "offset": p_int(0, 9000)})
    limit, offset = q.get("limit", 100), q.get("offset", 0)
    if offset + limit > MAX_FLOW_WINDOW:
        raise ApiHttpError(400, "bad_request", f"offset + limit は {MAX_FLOW_WINDOW} 以下にしてください(それより古いものは since / until で絞ってください)")
    fq = FlowQuery(since_ns=q.get("since"), until_ns=q.get("until"), addr=q.get("addr"), port=q.get("port"), proto=q.get("proto"),
                   run_id=q.get("run_id"), limit=offset + limit + 1)  # 「まだあるか」を知るために 1 件多く取る
    rows = repo.query_flows(fq)
    page = rows[offset:offset + limit]
    return _json({"flows": [f.to_dict() for f in page], "count": len(page), "limit": limit, "offset": offset,
                  "has_more": len(rows) > offset + limit})


def _sum_counters(items: list[Counters]) -> Counters:
    return Counters(*[sum(c[i] for c in items) for i in range(len(Counters._fields))])


def h_traffic(ctx: ApiContext, query: str) -> Response:
    repo = _need_repo(ctx)
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "until": p_time(now), "resolution": p_resolution})
    res = q.get("resolution", 60)
    until_ns = q.get("until", now)
    since_ns = q.get("since", until_ns - 3600 * 1_000_000_000)
    if until_ns <= since_ns:
        raise ApiHttpError(400, "bad_request", "until は since より後にしてください")
    if (until_ns - since_ns) // 1_000_000_000 > MAX_TRAFFIC_POINTS * res:
        raise ApiHttpError(400, "bad_request", f"範囲が広すぎます(resolution={res} では最大 {MAX_TRAFFIC_POINTS * res // 3600} 時間。resolution を粗くしてください)")
    points = repo.query_traffic(since_ns // 1_000_000_000, -(-until_ns // 1_000_000_000))
    buckets: dict[int, list[Counters]] = {}
    for p in points:
        buckets.setdefault(p.start_ns // 1_000_000_000 // res * res, []).append(p.counters)
    out = []
    for start_s in sorted(buckets):
        c = _sum_counters(buckets[start_s])
        out.append({"start_s": start_s, **c._asdict(), "packets": c.packets, "bytes": c.bytes})
    return _json({"resolution_s": res, "since_s": since_ns // 1_000_000_000, "until_s": until_ns // 1_000_000_000, "points": out})


def _event_dict(e: HealthEvent) -> dict[str, Any]:
    try:
        name = HealthLevel(e.level).name
    except ValueError:
        name = str(e.level)
    return {"ts_ns": e.ts_ns, "level": e.level, "level_name": name, "code": e.code, "message": e.message, "run_id": e.run_id}


def h_events(ctx: ApiContext, query: str) -> Response:
    repo = _need_repo(ctx)
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "limit": p_int(1, 1000)})
    since = q.get("since", now - 86_400 * 1_000_000_000)
    limit = q.get("limit", 100)
    return _json({"events": [_event_dict(e) for e in repo.query_events(since, limit)], "limit": limit})


DETECTORS = ("port_scan", "syn_flood", "dns", "beacon", "bad_ip")
MAX_ALERTS = 1000


def h_alerts(ctx: ApiContext, query: str) -> Response:
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "limit": p_int(1, MAX_ALERTS), "detector": p_choice(*DETECTORS),
                            "min_severity": p_int(0, 3), "addr": p_ip})
    since = q.get("since", now - 86_400 * 1_000_000_000)
    limit, det, sev, addr = q.get("limit", 100), q.get("detector"), q.get("min_severity", 0), q.get("addr")
    if ctx.repo is not None:  # 履歴(DB)があれば、それを使う(再起動をまたいで見られる)
        alerts, source = ctx.repo.query_alerts(since, limit, detector=det, min_severity=sev, addr=addr), "db"
    elif ctx.detect_enabled:  # 保存が無ければ、メモリにある直近のぶんだけ
        alerts = [a for a in ctx.recent_alerts(10_000) if a.ts_ns >= since and (det is None or a.detector == det) and int(a.severity) >= sev
                  and (addr is None or addr in (a.src, a.dst))][:limit]
        source = "memory"
    else:
        raise ApiHttpError(404, "detect_disabled", "検知(設定の [detect] enabled)も保存(DB)も無効なので、アラートはありません")
    return _json({"alerts": [a.to_dict() for a in alerts], "limit": limit, "source": source})


MAX_ACTIONS = 1000


def _response_repo(ctx: ApiContext) -> Repository:
    repo = ctx.response_repo if ctx.response_repo is not None else None
    if repo is None:
        raise ApiHttpError(404, "response_disabled", "対応(設定の [response] mode)が無効です")
    return repo


def h_response_actions(ctx: ApiContext, query: str) -> Response:
    """対応(遮断)の記録。**読み取りだけ**: 承認・却下・解除は、API からはできない(CLI の `netsentinel response`)。"""
    repo = _response_repo(ctx)
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "limit": p_int(1, MAX_ACTIONS), "status": p_choice(*ACTION_STATUSES), "addr": p_ip})
    since = q.get("since", now - 7 * 86_400 * 1_000_000_000)
    limit = q.get("limit", 100)
    statuses = [q["status"]] if "status" in q else None
    return _json({"actions": [a.to_dict() for a in repo.query_actions(statuses, limit, since_ns=since, addr=q.get("addr"))], "limit": limit})


def h_response_audit(ctx: ApiContext, query: str) -> Response:
    repo = _response_repo(ctx)
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "limit": p_int(1, MAX_ACTIONS), "action_id": p_int(0, 2**62)})
    since = q.get("since", now - 7 * 86_400 * 1_000_000_000)
    limit = q.get("limit", 100)
    return _json({"audit": [e.to_dict() for e in repo.query_audit(since, limit, action_id=q.get("action_id"))], "limit": limit})


def _run_dict(r: RunInfo) -> dict[str, Any]:
    return {"run_id": r.run_id, "started_ns": r.started_ns, "ended_ns": r.ended_ns, "end_reason": r.end_reason, "iface": r.iface, "meta": r.meta}


def h_runs(ctx: ApiContext, query: str) -> Response:
    repo = _need_repo(ctx)
    q = parse_query(query, {"limit": p_int(1, 100)})
    return _json({"runs": [_run_dict(r) for r in repo.runs(q.get("limit", 20))]})


def h_storage(ctx: ApiContext, query: str) -> Response:
    repo = _need_repo(ctx)
    parse_query(query, {})
    c = ctx.cached(("counts",), COUNTS_TTL_S, repo.counts)  # COUNT(*) は行数が多いと重いので、使い回す
    return _json({"runs": c.runs, "flows": c.flows, "traffic_minutes": c.traffic_minutes, "events": c.events, "alerts": c.alerts,
                  "schema_version": c.schema_version})


ROUTES: dict[str, Callable[[ApiContext, str], Response]] = {
    "/api/v1/status": h_status,
    "/api/v1/snapshot": h_snapshot,
    "/api/v1/health": h_health,
    "/api/v1/flows/active": h_active_flows,
    "/api/v1/flows": h_flows,
    "/api/v1/traffic": h_traffic,
    "/api/v1/events": h_events,
    "/api/v1/alerts": h_alerts,
    "/api/v1/response/actions": h_response_actions,
    "/api/v1/response/audit": h_response_audit,
    "/api/v1/runs": h_runs,
    "/api/v1/storage": h_storage,
}


def dispatch(ctx: ApiContext, path: str, query: str) -> Response:
    """パスに対応する処理を呼ぶ。ApiHttpError(400 / 404 / 503 など)は呼び出し側が応答にする。"""
    handler = ROUTES.get(path)
    if handler is None:
        raise ApiHttpError(404, "not_found", "そのパスはありません")
    try:
        return handler(ctx, query)
    except StorageError as exc:
        raise ApiHttpError(503, "storage_unavailable", "保存先(DB)にいま接続できません" + ("(しばらくすると直るかもしれません)" if exc.retryable else "")) from None
    except ValueError as exc:  # FlowQuery などの値の検査(利用者の入力の誤り)
        raise ApiHttpError(400, "bad_request", str(exc)) from None
