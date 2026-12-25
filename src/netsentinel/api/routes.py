"""エンドポイントの本体。HTTP(ソケット・ヘッダ)を知らない: (パス, クエリ) → (状態, JSON のバイト列)。

すべて読み取り専用(GET)。保存した履歴は Repository(core の Protocol)経由で読み、live の状態は SnapshotHub と
FlowTable の上位だけ(全フローを走査するので、結果を短く使い回す)。
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from netsentinel.api.hub import SnapshotHub, dumps
from netsentinel.api.params import ApiHttpError, p_choice, p_int, p_ip, p_ja4, p_resolution, p_sni, p_text, p_time, p_word, parse_query
from netsentinel.core.errors import StorageError
from netsentinel.core.interfaces import Repository
from netsentinel.core.models import ACTION_STATUSES, SEEN_KINDS, Alert, Counters, FlowQuery, FlowRecord, HealthEvent, HealthLevel, RunInfo, TlsRow
from netsentinel.core.textutil import ascii_lower

API_VERSION = 1
MAX_FLOW_WINDOW = 9_999  # offset + limit の上限(Repository の 1 回の取得上限 10,000 に、「まだあるか」の 1 件を足せる)
MAX_TRAFFIC_POINTS = 5_000
ACTIVE_TTL_S = 1.0
COUNTS_TTL_S = 30.0
ACTIVE_MAX = 100


@dataclass(frozen=True)
class Analysis:
    """相関(incident)と危険度順の計算(Step 22)。計算そのものは detect の純粋な関数で、Service が組み立てて渡す(api は detect を知らない)。
    incidents / rank が返すものは、`.to_dict(...)` と、host・max_severity などの属性を持つ(detect.correlate.Incident / detect.risk.HostRisk)。"""

    incidents: Callable[[Sequence[Alert]], list[Any]]  # 新しい順
    rank: Callable[[Sequence[Alert], int], list[Any]]  # (アラート, いまの ns) → 点数の高い順
    max_alerts: int = 5000
    window_s: float = 1800.0
    scoring: dict[str, Any] = field(default_factory=dict)


@dataclass
class ApiContext:
    hub: SnapshotHub
    repo: Repository | None = None
    active_flows: Callable[[int, str], list[FlowRecord]] = lambda n, by: []  # noqa: E731 - いまのフロー表の上位(Service が lock つきで渡す)
    status: Callable[[], dict[str, Any]] = lambda: {}  # noqa: E731
    recent_alerts: Callable[[int], list[Alert]] = lambda n: []  # noqa: E731 - 検知の、メモリにある直近のアラート(新しい順)。保存が無いときの代わり
    detect_enabled: bool = False
    recent_tls: Callable[[int, str | None, str | None, str | None], list[TlsRow]] = lambda n, host, ja4, sni: []  # noqa: E731 - 保存が無いときの、メモリにある TLS クライアントの記録
    analysis: Analysis | None = None  # 相関・危険度順(Step 22)。None なら /incidents /hosts /host は 404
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


DETECTORS = ("port_scan", "syn_flood", "dns", "beacon", "bad_ip", "fanout", "conn_fail", "volume", "long_conn", "odd_packets", "baseline", "ja4", "dns_domain", "dns_server", "bad_name")
MAX_ALERTS = 1000


def h_alerts(ctx: ApiContext, query: str) -> Response:
    """アラートの検索。detector / kind(完全一致)・min_severity・addr(src または dst)・text(message / subject に含まれる文字。英字の大文字小文字は区別しない)で絞れる。"""
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "limit": p_int(1, MAX_ALERTS), "detector": p_choice(*DETECTORS),
                            "min_severity": p_int(0, 3), "addr": p_ip, "kind": p_word, "text": p_text})
    since = q.get("since", now - 86_400 * 1_000_000_000)
    limit, det, sev, addr = q.get("limit", 100), q.get("detector"), q.get("min_severity", 0), q.get("addr")
    kind, text = q.get("kind"), q.get("text")
    if ctx.repo is not None:  # 履歴(DB)があれば、それを使う(再起動をまたいで見られる)
        alerts, source = ctx.repo.query_alerts(since, limit, detector=det, min_severity=sev, addr=addr, kind=kind, text=text), "db"
    elif ctx.detect_enabled:  # 保存が無ければ、メモリにある直近のぶんだけ
        needle = ascii_lower(text) if text else None
        alerts = [a for a in ctx.recent_alerts(10_000) if a.ts_ns >= since and (det is None or a.detector == det) and int(a.severity) >= sev
                  and (addr is None or addr in (a.src, a.dst)) and (kind is None or a.kind == kind)
                  and (needle is None or needle in ascii_lower(a.message) or needle in ascii_lower(a.subject))][:limit]
        source = "memory"
    else:
        raise ApiHttpError(404, "detect_disabled", "検知(設定の [detect] enabled)も保存(DB)も無効なので、アラートはありません")
    return _json({"alerts": [a.to_dict() for a in alerts], "limit": limit, "source": source})


# ---------------------------------------------------------------- 相関・危険度順・ホストの詳細(Step 22): 保存したアラートを読んで計算するだけ
DAY_NS = 86_400 * 1_000_000_000
MAX_HOST_DAYS = 7


def _need_analysis(ctx: ApiContext) -> Analysis:
    if ctx.analysis is None:
        raise ApiHttpError(404, "detect_disabled", "検知(設定の [detect] enabled)が無効なので、相関・危険度順は使えません")
    return ctx.analysis


def _analysis_alerts(ctx: ApiContext, since: int, *, addr: str | None = None) -> tuple[list[Alert], str, int]:
    """相関・危険度順に使うアラート(新しい方から max_alerts 件まで)と、その出どころ。誤検知として記録された規則に当てはまるものは、除く
    (規則を作る前に保存されたぶんが、順位に残り続けないように)。3 つめは、除いた件数。"""
    an = _need_analysis(ctx)
    now = ctx.clock_ns()
    if ctx.repo is not None:
        alerts, source = ctx.repo.query_alerts(since, an.max_alerts, addr=addr), "db"
        rules = ctx.repo.query_suppressions(now)
    elif ctx.detect_enabled:
        alerts = [a for a in ctx.recent_alerts(10_000) if a.ts_ns >= since and (addr is None or addr in (a.src, a.dst))][:an.max_alerts]
        source, rules = "memory", []
    else:
        raise ApiHttpError(404, "detect_disabled", "検知(設定の [detect] enabled)も保存(DB)も無効なので、アラートはありません")
    kept = [a for a in alerts if not any(r.matches(a) for r in rules)]
    return kept, source, len(alerts) - len(kept)


def h_incidents(ctx: ApiContext, query: str) -> Response:
    """同じホストの検知を、時間でまとめたもの(incident)。**読み取りだけ**: 新しいアラートを作らず、重大度も変えない。
    段階の順は、検知した時刻の順にすぎない(攻撃の筋書きを断定するものではない)。"""
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "limit": p_int(1, 200), "addr": p_ip, "min_severity": p_int(0, 3), "alerts": p_choice("0", "1")})
    since = q.get("since", now - DAY_NS)
    limit, sev = q.get("limit", 50), q.get("min_severity", 0)
    alerts, source, hidden = _analysis_alerts(ctx, since, addr=q.get("addr"))
    incs = [i for i in _need_analysis(ctx).incidents(alerts) if int(i.max_severity) >= sev and (q.get("addr") is None or i.host == q["addr"])]
    with_alerts = q.get("alerts") == "1"
    return _json({"incidents": [i.to_dict(with_alerts=with_alerts) for i in incs[:limit]], "total": len(incs), "limit": limit, "source": source,
                  "hidden_by_suppression": hidden, "window_s": ctx.analysis.window_s})  # type: ignore[union-attr]


def h_hosts(ctx: ApiContext, query: str) -> Response:
    """ホストを「調べる順」に並べたもの。点数は確率ではない(内訳の `breakdown` で、なぜこの順かが読める)。**読み取りだけ**。"""
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "limit": p_int(1, 200)})
    since = q.get("since", now - DAY_NS)
    limit = q.get("limit", 50)
    alerts, source, hidden = _analysis_alerts(ctx, since)
    an = _need_analysis(ctx)
    ranked = an.rank(alerts, now)
    inc_count: dict[str, int] = {}
    for i in an.incidents(alerts):
        inc_count[i.host] = inc_count.get(i.host, 0) + 1
    hosts = [{**r.to_dict(), "incidents": inc_count.get(r.host, 0)} for r in ranked[:limit]]
    return _json({"hosts": hosts, "total": len(ranked), "limit": limit, "source": source, "hidden_by_suppression": hidden,
                  "scoring": {**an.scoring, "note": "点数は確率ではなく、調べる順番の目安です。重大度×確信度を、古いほど軽くして足し、検知器ごとに上限をかけています"}})


def h_host(ctx: ApiContext, query: str) -> Response:
    """1 台のホストの詳しい状況: 危険度の内訳・incident・1 時間ごとの変化(アラート数と外部への送信量・相手の数)・新しく見えた相手・TLS の記録。"""
    now = ctx.clock_ns()
    q = parse_query(query, {"addr": p_ip, "since": p_time(now)})
    addr = q.get("addr")
    if addr is None:
        raise ApiHttpError(400, "bad_request", "addr(IP アドレス)が必要です")
    since = max(q.get("since", now - DAY_NS), now - MAX_HOST_DAYS * DAY_NS)
    alerts, source, hidden = _analysis_alerts(ctx, since, addr=addr)
    an = _need_analysis(ctx)
    risk = [r for r in an.rank(alerts, now) if r.host == addr]
    incs = [i for i in an.incidents(alerts) if i.host == addr]
    hours: dict[int, dict[str, Any]] = {}
    for a in alerts:
        h = hours.setdefault(a.ts_ns // 1_000_000_000 // 3600 * 3600, {"alerts": 0, "max_severity": 0, "ext_out": None, "peers": None})
        h["alerts"] += 1
        h["max_severity"] = max(h["max_severity"], int(a.severity))
    new_seen: list[dict[str, Any]] = []
    tls: list[dict[str, Any]] = []
    if ctx.repo is not None:
        for r in ctx.repo.query_host_hours(since // 1_000_000_000 // 3600 * 3600):
            if r.host == addr:
                h = hours.setdefault(r.hour_s, {"alerts": 0, "max_severity": 0, "ext_out": None, "peers": None})
                h["ext_out"], h["peers"] = r.ext_out, r.peers
        new_seen = [r._asdict() for r in ctx.repo.query_new_seen(since, 200, host=addr) if r.kind != "host"]
        tls = [r._asdict() for r in ctx.repo.query_tls(100, host=addr)]
    elif ctx.detect_enabled:
        tls = [r._asdict() for r in ctx.recent_tls(100, addr, None, None)]
    activity = [{"hour_s": k, **v} for k, v in sorted(hours.items())]
    return _json({"host": addr, "since_ns": since, "risk": risk[0].to_dict() if risk else None, "incidents": [i.to_dict(with_alerts=True) for i in incs],
                  "activity": activity, "new_seen": new_seen, "tls": tls, "source": source, "hidden_by_suppression": hidden})


MAX_NEW = 500


def h_new(ctx: ApiContext, query: str) -> Response:
    """新しく見えたホスト・接続先(「初めて」の記録。Step 18): since 以降に初めて見えたものを、新しい順に。学習期間中は、ほぼ全部が「新しい」。**読み取りだけ**。"""
    repo = _need_repo(ctx)
    now = ctx.clock_ns()
    q = parse_query(query, {"since": p_time(now), "limit": p_int(1, MAX_NEW), "host": p_ip, "kind": p_choice(*SEEN_KINDS)})
    since = q.get("since", now - DAY_NS)
    limit = q.get("limit", 100)
    rows = repo.query_new_seen(since, limit, host=q.get("host"), kind=q.get("kind"))
    return _json({"new": [r._asdict() for r in rows], "limit": limit, "kinds": list(SEEN_KINDS)})


def h_suppressions(ctx: ApiContext, query: str) -> Response:
    """誤検知として記録された規則(読み取りだけ)。作る・終わらせるのは、CLI の `netsentinel suppress`(API・画面からはできない)。"""
    repo = _need_repo(ctx)
    now = ctx.clock_ns()
    q = parse_query(query, {"all": p_choice("0", "1"), "limit": p_int(1, 1000)})
    rows = repo.query_suppressions(now, active_only=q.get("all") != "1", limit=q.get("limit", 200))
    return _json({"suppressions": [r.to_dict(now) for r in rows]})


MAX_TLS = 2000


def h_tls(ctx: ApiContext, query: str) -> Response:
    """TLS クライアントの記録(Step 20): 内部ホストごとの JA4・SNI・宛先と、初めて・最後に見た時刻・回数。**読み取りだけ**。
    JA4 はクライアントの実装の目印で、悪性かどうかの判定ではない。`ja4s` は、返した行を JA4 でまとめたもの(その JA4 を使ったホストの数など)。"""
    q = parse_query(query, {"limit": p_int(1, MAX_TLS), "host": p_ip, "ja4": p_ja4, "sni": p_sni})
    limit, host, ja4, sni = q.get("limit", 200), q.get("host"), q.get("ja4"), q.get("sni")
    if ctx.repo is not None:
        rows, source = ctx.repo.query_tls(limit, host=host, ja4=ja4, sni=sni), "db"
    elif ctx.detect_enabled:
        rows, source = ctx.recent_tls(limit, host, ja4, sni), "memory"
    else:
        raise ApiHttpError(404, "detect_disabled", "検知(設定の [detect] enabled)も保存(DB)も無効なので、TLS の記録はありません")
    groups: dict[str, dict[str, Any]] = {}
    for r in rows:
        g = groups.setdefault(r.ja4, {"ja4": r.ja4, "hosts": set(), "snis": set(), "connections": 0, "last_ns": 0})
        g["hosts"].add(r.host)
        if r.sni:
            g["snis"].add(r.sni)
        g["connections"] += r.count
        g["last_ns"] = max(g["last_ns"], r.last_ns)
    ja4s = sorted(({"ja4": g["ja4"], "hosts": len(g["hosts"]), "snis": len(g["snis"]), "connections": g["connections"], "last_ns": g["last_ns"]}
                   for g in groups.values()), key=lambda g: (-g["last_ns"], g["ja4"]))
    return _json({"tls": [r._asdict() for r in rows], "ja4s": ja4s, "limit": limit, "source": source})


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
    "/api/v1/incidents": h_incidents,
    "/api/v1/hosts": h_hosts,
    "/api/v1/host": h_host,
    "/api/v1/new": h_new,
    "/api/v1/suppressions": h_suppressions,
    "/api/v1/tls": h_tls,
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
