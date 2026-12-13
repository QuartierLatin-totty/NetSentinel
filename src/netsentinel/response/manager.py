"""対応マネージャ(core 側): アラート → 提案 → (承認)→ 適用 → 期限切れ・解除 → 照合。

* `on_alert` は、検知のロックの中から呼ばれる。ここでは**キューに入れるだけ**(待たない・DB に触らない)。
* 実際の処理は、1 秒ごとの `tick()`(別スレッド)。失敗しても落ちず、次の周期に再試行する。
* responder に届かない間は、承認済みの対応を保留して再試行する(間隔は指数的に伸ばす。上限回数で failed)。
  遮断の期限は、responder 側のカーネルが数える。このプロセスが止まっていても、期限が来れば解除される。
* 起動し直しても、DB の記録と responder の実際の状態(list)を照合して、ずれを直す(適用済みなのに無いもの → removed)。
"""

from __future__ import annotations

import collections
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from netsentinel.core.errors import IpcError, ResponderError
from netsentinel.core.interfaces import Repository
from netsentinel.core.models import ACTIVE_STATUSES, ActionRecord, Alert
from netsentinel.core.models.response import clip
from netsentinel.response.actions import COUNTED_PER_HOUR, HOUR_NS, NS, record
from netsentinel.response.client import ResponderLike
from netsentinel.response.config import ResponseConfig
from netsentinel.response.decide import decide
from netsentinel.response.protocol import ErrorCode
from netsentinel.response.safety import HostFacts, parse_networks, read_host_facts, refusal_reason

log = logging.getLogger(__name__)
QUEUE_MAX = 1024
PERMANENT_ERRORS = (ErrorCode.REFUSED, ErrorCode.LIMIT, ErrorCode.BAD_REQUEST, ErrorCode.UNKNOWN_COMMAND)  # 繰り返しても通らない


class ResponseManager:
    def __init__(self, cfg: ResponseConfig, repo: Repository, client: ResponderLike | None, *, mode: str | None = None,
                 facts: Callable[[], HostFacts] = read_host_facts, clock_ns: Callable[[], int] = time.time_ns,
                 tick_interval_s: float = 1.0, reconcile_interval_s: float = 30.0, facts_ttl_s: float = 30.0,
                 max_attempts: int = 8, start: bool = True) -> None:
        self.cfg = cfg
        self.mode = cfg.mode if mode is None else mode
        if self.mode not in ("off", "dry_run", "approve", "auto"):
            raise ValueError(f"mode が不正です: {self.mode!r}")
        if self.mode in ("approve", "auto") and client is None:
            raise ValueError("approve / auto には responder への接続が必要です")
        self.repo, self.client = repo, client
        self._facts_fn, self._clock, self._facts_ttl = facts, clock_ns, facts_ttl_s
        self._interval, self._reconcile_every = tick_interval_s, int(reconcile_interval_s * NS)
        self._max_attempts = max_attempts
        self._queue: collections.deque[Alert] = collections.deque(maxlen=QUEUE_MAX)
        self._qlock = threading.Lock()
        self.queue_dropped = 0
        self.counters: collections.Counter[str] = collections.Counter()
        self._facts: HostFacts | None = None
        self._facts_at = 0
        self._attempts: dict[int, int] = {}
        self._retry_at: dict[int, int] = {}
        self._last_reconcile = 0
        self._last_limit_audit = 0
        self.reachable: bool | None = None
        self.last_error = ""  # responder との通信の、直近のエラー(つながれば空に戻る)
        self.last_step_error = ""  # 周期処理の、直近の想定外のエラー
        self.unknown_entries = 0
        self._status_cache: tuple[float, dict[str, Any]] | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if start and self.mode != "off":
            self._thread = threading.Thread(target=self._loop, name="response-manager", daemon=True)
            self._thread.start()

    # ---------------------------------------------------------------- 入口(検知のロックの中から呼ばれる: 待たない)
    def on_alert(self, alert: Alert) -> None:
        if self.mode == "off":
            return
        with self._qlock:
            if len(self._queue) >= QUEUE_MAX:
                self.queue_dropped += 1  # 古いものから捨てる(deque の maxlen)。数える
            self._queue.append(alert)

    # ---------------------------------------------------------------- 周期処理
    def _loop(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self.tick(self._clock())
            except Exception:  # noqa: BLE001 - 想定外でも、スレッドは続ける
                log.exception("対応マネージャの周期処理で想定外のエラー")

    def facts(self, now_ns: int) -> HostFacts:
        if self._facts is None or now_ns - self._facts_at >= self._facts_ttl * NS:
            first = self._facts is None
            self._facts, self._facts_at = self._facts_fn(), now_ns
            if first and self._facts.problems:
                log.warning("この機器の情報の一部を読めませんでした: %s", "; ".join(self._facts.problems))
        return self._facts

    def tick(self, now_ns: int) -> None:
        if self.mode == "off":
            return
        for step in (self._drain, self._expire_pending, self._apply_approved, self._apply_removing, self._expire_applied, self._reconcile):
            try:
                step(now_ns)
            except Exception as exc:  # noqa: BLE001 - 1 つの段階の失敗で、他の段階(期限切れの解除など)を止めない
                self.counters["step_errors"] += 1
                self.last_step_error = clip(f"{step.__name__}: {exc}", 200)
                log.warning("対応マネージャの %s に失敗しました(次の周期に再試行): %s", step.__name__, exc)

    # ---------------------------------------------------------------- 提案
    def _drain(self, now_ns: int) -> None:
        while True:
            with self._qlock:
                if not self._queue:
                    return
                alert = self._queue.popleft()
            self._propose(alert, now_ns)

    def _propose(self, alert: Alert, now_ns: int) -> None:
        facts = self.facts(now_ns)
        decision = decide(alert, self.cfg, facts.local_set())
        if decision.skip:
            self.counters[f"skip:{decision.skip}"] += 1
            return
        protected = (*parse_networks(self.cfg.protect), *facts.protected())
        for p in decision.proposals:
            why = refusal_reason(p.addr, protected)
            if why is not None:
                self.counters["refused"] += 1
                record(self.repo, now_ns, "refused", 0, "manager", addr=p.addr, direction=p.direction, reason=why, stage="propose",
                       detector=alert.detector, kind=alert.kind)
                continue
            if self.mode == "dry_run":
                dup = self.repo.query_actions(["dry_run"], limit=100, since_ns=now_ns - p.ttl_s * NS, addr=p.addr)
            else:
                dup = self.repo.query_actions(ACTIVE_STATUSES, limit=100, addr=p.addr)
            if any(x.direction == p.direction for x in dup):
                self.counters["skip:duplicate"] += 1
                continue
            if self._over_limit(now_ns):
                continue
            status = {"dry_run": "dry_run", "approve": "pending", "auto": "approved"}[self.mode]
            actor = "auto" if self.mode == "auto" else ""
            rec = ActionRecord(0, now_ns, now_ns, status, p.direction, p.addr, p.ttl_s, 0, "alert", alert.detector, alert.kind,
                               int(alert.severity), alert.ts_ns, p.reason, actor, "")
            aid = self.repo.insert_action(rec)
            self.counters[f"proposed:{status}"] += 1
            record(self.repo, now_ns, "dry_run" if status == "dry_run" else "proposed", aid, actor or "manager", mode=self.mode,
                   direction=p.direction, addr=p.addr, ttl_s=p.ttl_s, detector=alert.detector, kind=alert.kind, severity=int(alert.severity),
                   alert_ts_ns=alert.ts_ns, src=alert.src, dst=alert.dst)

    def _over_limit(self, now_ns: int) -> bool:
        """上限を超えるときは、提案を作らない(行を増やさない: 送信元を偽った大量のアラートで、DB が膨らまないように)。監査は 1 分に 1 回。"""
        reason = ""
        if self.mode != "dry_run" and len(self.repo.query_actions(ACTIVE_STATUSES, limit=self.cfg.max_active)) >= self.cfg.max_active:
            reason = f"max_active={self.cfg.max_active}"
        elif len(self.repo.query_actions(COUNTED_PER_HOUR, since_ns=now_ns - HOUR_NS, limit=self.cfg.max_per_hour)) >= self.cfg.max_per_hour:
            reason = f"max_per_hour={self.cfg.max_per_hour}"
        if not reason:
            return False
        self.counters["limit"] += 1
        if now_ns - self._last_limit_audit >= 60 * NS:
            self._last_limit_audit = now_ns
            record(self.repo, now_ns, "limit_reached", 0, "manager", limit=reason, dropped_total=self.counters["limit"])
        return True

    # ---------------------------------------------------------------- 承認待ちの期限
    def _expire_pending(self, now_ns: int) -> None:
        cutoff = now_ns - self.cfg.pending_timeout_s * NS
        for a in self.repo.query_actions(["pending"], limit=500):
            if a.created_ns <= cutoff and self.repo.update_action(a.id, ["pending"], "expired", now_ns, actor="manager"):
                record(self.repo, now_ns, "pending_expired", a.id, "manager")

    # ---------------------------------------------------------------- 適用
    def _touch(self, ok: bool, err: str = "") -> None:
        self.reachable = ok
        self.last_error = "" if ok else clip(err, 200)

    def _apply_approved(self, now_ns: int) -> None:
        if self.mode not in ("approve", "auto") or self.client is None:
            return
        for a in reversed(self.repo.query_actions(["approved"], limit=200)):  # 古いものから
            if now_ns < self._retry_at.get(a.id, 0):
                continue
            try:
                self.client.block(a.direction, a.addr, a.ttl_s, a.reason, a.id)
            except ResponderError as exc:
                self._touch(True)
                if exc.code in PERMANENT_ERRORS:
                    self._fail(a, exc.message, now_ns)
                else:
                    self._retry(a, str(exc), now_ns)
                continue
            except IpcError as exc:
                self._touch(False, str(exc))
                self._retry(a, str(exc), now_ns)
                continue
            self._touch(True)
            self._attempts.pop(a.id, None)
            self._retry_at.pop(a.id, None)
            if self.repo.update_action(a.id, ["approved"], "applied", now_ns, expires_ns=now_ns + a.ttl_s * NS, error=""):
                self.counters["applied"] += 1
                record(self.repo, now_ns, "applied", a.id, "manager", direction=a.direction, addr=a.addr, ttl_s=a.ttl_s)
            else:  # 適用している間に、却下などで状態が変わった: 入れた遮断を戻す
                self.counters["applied_then_cancelled"] += 1
                try:
                    self.client.unblock(a.direction, a.addr)
                except (IpcError, ResponderError):
                    log.warning("取り消された対応 %d の遮断を戻せませんでした(期限で解除されます)", a.id)
                record(self.repo, now_ns, "apply_cancelled", a.id, "manager")

    def _retry(self, a: ActionRecord, msg: str, now_ns: int) -> None:
        n = self._attempts[a.id] = self._attempts.get(a.id, 0) + 1
        if n >= self._max_attempts:
            self._fail(a, f"{n} 回試しましたが適用できませんでした: {msg}", now_ns)
            return
        self._retry_at[a.id] = now_ns + min(2 ** n, 60) * NS
        self.counters["retries"] += 1

    def _fail(self, a: ActionRecord, msg: str, now_ns: int) -> None:
        self._attempts.pop(a.id, None)
        self._retry_at.pop(a.id, None)
        if self.repo.update_action(a.id, [a.status], "failed", now_ns, actor="manager", error=clip(msg)):
            self.counters["failed"] += 1
            record(self.repo, now_ns, "apply_failed" if a.status == "approved" else "remove_failed", a.id, "manager", error=clip(msg))

    # ---------------------------------------------------------------- 解除(手動)
    def _apply_removing(self, now_ns: int) -> None:
        if self.client is None:
            return
        for a in self.repo.query_actions(["removing"], limit=200):
            if now_ns < self._retry_at.get(a.id, 0):
                continue
            try:
                self.client.unblock(a.direction, a.addr)
            except ResponderError as exc:
                self._touch(True)
                self._fail(a, exc.message, now_ns) if exc.code in PERMANENT_ERRORS else self._retry(a, str(exc), now_ns)
                continue
            except IpcError as exc:
                self._touch(False, str(exc))
                self._retry(a, str(exc), now_ns)
                continue
            self._touch(True)
            self._attempts.pop(a.id, None)
            if self.repo.update_action(a.id, ["removing"], "removed", now_ns, actor="manager"):
                record(self.repo, now_ns, "removed", a.id, "manager")

    # ---------------------------------------------------------------- 期限切れ
    def _expire_applied(self, now_ns: int) -> None:
        for a in self.repo.query_actions(["applied"], limit=1000):
            if a.expires_ns and a.expires_ns <= now_ns:
                if self.client is not None:  # 期限はカーネルが数えているので、通常はもう消えている。念のための解除(失敗してもよい)
                    try:
                        self.client.unblock(a.direction, a.addr)
                    except (IpcError, ResponderError):
                        pass
                if self.repo.update_action(a.id, ["applied"], "expired", now_ns, actor="manager"):
                    self.counters["expired"] += 1
                    record(self.repo, now_ns, "expired", a.id, "manager")

    # ---------------------------------------------------------------- 照合
    def _reconcile(self, now_ns: int) -> None:
        if self.client is None or self.mode not in ("approve", "auto"):
            return
        if self._last_reconcile and now_ns - self._last_reconcile < self._reconcile_every:
            return
        self._last_reconcile = now_ns
        try:
            entries = self.client.entries()
        except (IpcError, ResponderError) as exc:
            self._touch(False, str(exc))
            return
        self._touch(True)
        present = {(str(e.get("dir")), str(e.get("addr"))) for e in entries}
        applied = self.repo.query_actions(["applied"], limit=1000)
        known = {(a.direction, a.addr) for a in applied}
        self.unknown_entries = len(present - known)
        for a in applied:
            if (a.direction, a.addr) not in present and a.expires_ns > now_ns + 5 * NS:  # 期限前に消えた(手動の nft・responder の作り直し)
                if self.repo.update_action(a.id, ["applied"], "removed", now_ns, actor="reconcile", error="responder の遮断に見当たりません(期限前に消えました)"):
                    self.counters["vanished"] += 1
                    record(self.repo, now_ns, "vanished", a.id, "reconcile", direction=a.direction, addr=a.addr)

    # ---------------------------------------------------------------- 状態(API / CLI / 健全性)
    def health_disabled(self) -> tuple[str, ...]:
        """健全性に出す「止まっている部品」。承認・自動の運用中に responder へ届かないとき。"""
        if self.mode in ("approve", "auto") and self.reachable is False:
            return ("response:responder_unreachable",)
        return ()

    def status(self, max_age_s: float = 0.0) -> dict[str, Any]:
        """画面・API 用。DB を数えるので、max_age_s の間は、前回の結果を使う。DB が読めないときは、数えずに状態だけ返す。"""
        now = time.monotonic()
        cached = self._status_cache
        if cached is not None and now - cached[0] < max_age_s:
            return cached[1]
        out = self._status()
        self._status_cache = (now, out)
        return out

    def _status(self) -> dict[str, Any]:
        def n(status: str) -> int | None:
            try:
                return len(self.repo.query_actions([status], limit=1000))
            except Exception:  # noqa: BLE001 - DB が読めなくても、状態の表示は止めない
                return None

        return {"mode": self.cfg.mode, "effective_mode": self.mode, "reachable": self.reachable, "last_error": self.last_error, "last_step_error": self.last_step_error,
                "pending": n("pending"), "approved": n("approved"), "applied": n("applied"), "failed": n("failed"),
                "queue_dropped": self.queue_dropped, "unknown_entries": self.unknown_entries, "counters": dict(self.counters),
                "problems": list(self._facts.problems) if self._facts is not None else []}

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=10)
        if self.mode != "off":  # キューに残っているアラートの提案だけは、記録しておく(適用は、次の起動が DB から拾う)
            try:
                self._drain(self._clock())
            except Exception:  # noqa: BLE001
                log.warning("停止時に、残りのアラートの提案を記録できませんでした", exc_info=True)
        if self.client is not None:
            self.client.close()

