"""対応マネージャの境界値の試験(変異テストで、境界を動かしても落ちなかった箇所を固定する)。

再試行の間隔・回数、一度に処理する件数の上限、時間の境界(ちょうど / 1 ナノ秒前後)、件数のカウンタ。
"""

from __future__ import annotations

import logging
import threading

import pytest
from response_helpers import FACTS, LOCAL, NS, T0, alert, cfg

from netsentinel.core.errors import IpcError, ResponderError
from netsentinel.core.models import ActionRecord, Severity
from netsentinel.response.manager import ResponseManager
from netsentinel.storage import MemoryRepository


class Stub:
    """ResponderLike の、手で操る偽物: 呼ばれた回数を数え、失敗のしかたを選べる。"""

    def __init__(self) -> None:
        self.fail: Exception | None = None
        self.calls: list[tuple] = []
        self.present: list[dict] = []

    def _do(self, *call):
        self.calls.append(call)
        if self.fail is not None:
            raise self.fail

    def block(self, direction, addr, ttl_s, reason="", action_id=0):
        self._do("block", direction, addr)
        return {}

    def unblock(self, direction, addr):
        self._do("unblock", direction, addr)
        return True

    def entries(self):
        self._do("entries")
        return self.present

    def ping(self):
        pass

    def status(self):
        return {}

    def flush(self):
        return 0

    def close(self):
        pass


def make(mode="approve", client=None, now=T0, **kw):
    repo = MemoryRepository()
    repo.migrate()
    box = {"now": now}
    clock = lambda: box["now"]  # noqa: E731
    cfgkw = kw.pop("cfgkw", {})
    if client is None and mode in ("approve", "auto"):
        client = Stub()
    mgr = ResponseManager(cfg(mode=mode, **cfgkw), repo, client, facts=lambda: FACTS, clock_ns=clock, start=False, **kw)
    return mgr, repo, box


def add(repo, status, i=0, created=T0, ttl=600, expires=0, direction="in"):
    return repo.insert_action(ActionRecord(0, created, created, status, direction, f"203.0.{i // 250}.{i % 250 + 1}", ttl, expires))


def statuses(repo):
    return sorted(a.status for a in repo.query_actions(None, 5000))


# ---------------------------------------------------------------- 既定値と起動
def test_constructor_defaults_and_thread_start_rules() -> None:
    mgr, _, _ = make("dry_run")
    assert (mgr._interval, mgr._facts_ttl, mgr._max_attempts, mgr._reconcile_every) == (1.0, 30.0, 8, 30 * NS)  # noqa: SLF001
    assert (mgr._facts, mgr._facts_at, mgr._last_reconcile, mgr._last_limit_audit, mgr.unknown_entries) == (None, 0, 0, 0, 0)  # noqa: SLF001
    assert mgr._thread is None  # start=False なら、スレッドは作らない  # noqa: SLF001
    repo = MemoryRepository()
    repo.migrate()
    for mode, expect_thread in (("off", False), ("dry_run", True)):
        m = ResponseManager(cfg(mode=mode), repo, None, mode=mode, facts=lambda: FACTS, start=True)
        try:
            assert (m._thread is not None) is expect_thread  # noqa: SLF001
        finally:
            m.close()
    assert not [t for t in threading.enumerate() if t.name.startswith("response")]


# ---------------------------------------------------------------- 事実の読み直し
def test_facts_are_reread_exactly_at_the_ttl_and_first_call_reads_even_with_a_tiny_clock(caplog) -> None:
    n = {"calls": 0}

    def facts():
        n["calls"] += 1
        return FACTS

    repo = MemoryRepository()
    repo.migrate()
    mgr = ResponseManager(cfg(mode="dry_run"), repo, None, facts=facts, clock_ns=lambda: 0, start=False, facts_ttl_s=30.0)
    assert mgr.facts(5 * NS) is FACTS and n["calls"] == 1  # 時計が小さくても、最初は必ず読む
    mgr.facts(5 * NS + 30 * NS - 1)
    assert n["calls"] == 1
    mgr.facts(5 * NS + 30 * NS)  # ちょうど 30 秒: 読み直す
    assert n["calls"] == 2


def test_facts_problems_are_logged_only_the_first_time(caplog) -> None:
    from netsentinel.response.safety import HostFacts

    bad = HostFacts(local=(LOCAL,), gateways=(), dns=(), problems=("x: 読めません",))
    repo = MemoryRepository()
    repo.migrate()
    mgr = ResponseManager(cfg(mode="dry_run"), repo, None, facts=lambda: bad, clock_ns=lambda: 0, start=False, facts_ttl_s=1.0)
    with caplog.at_level(logging.WARNING, logger="netsentinel.response.manager"):
        mgr.facts(0)
        mgr.facts(10 * NS)
        mgr.facts(20 * NS)
    assert len([r for r in caplog.records if "読めませんでした" in r.getMessage()]) == 1


# ---------------------------------------------------------------- 提案
def test_refused_proposal_counts_once_and_audit_has_no_action_id() -> None:
    mgr, repo, box = make("dry_run")
    mgr.on_alert(alert(src="10.0.0.1", dst=LOCAL))  # ゲートウェイからのスキャン: 保護対象
    mgr.tick(box["now"])
    assert mgr.counters["refused"] == 1 and repo.query_actions(None, 10) == []
    [e] = repo.query_audit(0, 10)
    assert (e.event, e.action_id, e.actor, e.detail["stage"]) == ("refused", 0, "manager", "propose")


def test_proposed_row_fields_and_counters() -> None:
    mgr, repo, box = make("approve")
    mgr.on_alert(alert(src="203.0.113.9", dst=LOCAL, sev=Severity.HIGH, ts=T0 - 5))
    mgr.tick(box["now"])
    [a] = repo.query_actions(None, 10)
    assert (a.status, a.expires_ns, a.severity, a.alert_ts_ns, a.source, a.actor, a.error) == ("pending", 0, 3, T0 - 5, "alert", "", "")
    assert mgr.counters["proposed:pending"] == 1
    [e] = repo.query_audit(0, 10)
    assert (e.event, e.actor, e.action_id) == ("proposed", "manager", a.id)


def test_auto_mode_actor_and_counter() -> None:
    mgr, repo, box = make("auto", Stub())
    mgr.on_alert(alert(src="203.0.113.9", dst=LOCAL))
    mgr.tick(box["now"])
    assert mgr.counters["proposed:approved"] == 1 and mgr.counters["applied"] == 1
    assert repo.query_audit(0, 10)[-1].actor == "auto"


def test_step_errors_are_counted_once_and_the_message_is_clipped() -> None:
    mgr, _, box = make("dry_run")

    def boom(_now):
        raise RuntimeError("x" * 1000)

    mgr._drain = boom  # type: ignore[method-assign]  # noqa: SLF001
    mgr.tick(box["now"])
    assert mgr.counters["step_errors"] == 1 and len(mgr.last_step_error) == 200 and mgr.last_step_error.endswith("…")


def test_limit_audit_is_written_once_per_minute_exactly() -> None:
    mgr, repo, box = make("dry_run", cfgkw={"max_per_hour": 1})

    def feed(i):
        mgr.on_alert(alert(src=f"203.0.113.{i}", dst=LOCAL))
        mgr.tick(box["now"])

    feed(1)  # 1 件目は入る
    feed(2)
    n_audits = lambda: len([e for e in repo.query_audit(0, 100) if e.event == "limit_reached"])  # noqa: E731
    assert n_audits() == 1
    [lim] = [e for e in repo.query_audit(0, 100) if e.event == "limit_reached"]
    assert (lim.action_id, lim.actor) == (0, "manager") and lim.detail["limit"] == "max_per_hour=1"
    box["now"] += 60 * NS - 1
    feed(3)
    assert n_audits() == 1  # 59.999999999 秒後: まだ
    box["now"] += 1
    feed(4)
    assert n_audits() == 2  # ちょうど 60 秒後: 書く
    assert len(repo.query_actions(None, 100)) == 1  # 行は増えない


def test_max_active_and_per_hour_limits_are_checked_with_exact_counts() -> None:
    mgr, repo, box = make("approve", cfgkw={"max_active": 2})
    for i in (1, 2, 3):
        mgr.on_alert(alert(src=f"203.0.113.{i}", dst=LOCAL))
    mgr.tick(box["now"])
    assert len(repo.query_actions(None, 10)) == 2 and mgr.counters["limit"] == 1  # 2 件で頭打ち・超えた 1 件を数える
    mgr2, repo2, box2 = make("approve", cfgkw={"max_per_hour": 2})
    for i in (1, 2, 3):
        mgr2.on_alert(alert(src=f"203.0.113.{i}", dst=LOCAL))
    mgr2.tick(box2["now"])
    assert len(repo2.query_actions(None, 10)) == 2 and mgr2.counters["limit"] == 1


# ---------------------------------------------------------------- 承認待ちの期限
def test_pending_expires_exactly_at_the_timeout() -> None:
    mgr, repo, box = make("approve", cfgkw={"pending_timeout_s": 600})
    a_old = add(repo, "pending", 1, created=T0 - 600 * NS)  # ちょうど 600 秒前: 期限切れ
    a_new = add(repo, "pending", 2, created=T0 - 600 * NS + 1)  # 1 ns 新しい: まだ待つ
    mgr.tick(box["now"])
    assert repo.get_action(a_old).status == "expired" and repo.get_action(a_new).status == "pending"


def test_batch_sizes_per_tick() -> None:
    # 承認待ちの期限切れ: 1 周期に 500 件まで
    mgr, repo, box = make("approve", cfgkw={"pending_timeout_s": 60})
    for i in range(501):
        add(repo, "pending", i, created=T0 - 3600 * NS)
    mgr._expire_pending(box["now"])  # noqa: SLF001
    assert statuses(repo).count("expired") == 500
    # 適用待ち: 1 周期に 200 件まで(古いものから)
    stub = Stub()
    mgr, repo, box = make("approve", stub)
    for i in range(201):
        add(repo, "approved", i)
    mgr._apply_approved(box["now"])  # noqa: SLF001
    assert statuses(repo).count("applied") == 200 and len([c for c in stub.calls if c[0] == "block"]) == 200
    # 解除待ち: 1 周期に 200 件まで
    stub = Stub()
    mgr, repo, box = make("approve", stub)
    for i in range(201):
        add(repo, "removing", i, expires=T0 + 600 * NS)
    mgr._apply_removing(box["now"])  # noqa: SLF001
    assert statuses(repo).count("removed") == 200
    # 期限切れの適用中: 1 周期に 1000 件まで
    mgr, repo, box = make("approve", None)
    for i in range(1001):
        add(repo, "applied", i, expires=T0 - NS)
    mgr._expire_applied(box["now"])  # noqa: SLF001
    assert statuses(repo).count("expired") == 1000
    # 状態の件数: 1000 件で頭打ち
    mgr, repo, box = make("approve", None)
    for i in range(1001):
        add(repo, "pending", i)
    assert mgr.status()["pending"] == 1000
    # 照合: 1000 件まで
    stub = Stub()
    mgr, repo, box = make("approve", stub)
    for i in range(1001):
        add(repo, "applied", i, expires=T0 + 3600 * NS)
    mgr._reconcile(box["now"])  # noqa: SLF001
    assert mgr.counters["vanished"] == 1000


# ---------------------------------------------------------------- 適用・再試行
def test_apply_oldest_first_and_counters() -> None:
    stub = Stub()
    mgr, repo, box = make("approve", stub)
    first, second = add(repo, "approved", 1, created=T0 - 10), add(repo, "approved", 2, created=T0 - 5)
    mgr._apply_approved(box["now"])  # noqa: SLF001
    assert [c[2] for c in stub.calls] == [repo.get_action(first).addr, repo.get_action(second).addr]
    assert mgr.counters["applied"] == 2 and mgr.reachable is True
    a = repo.get_action(first)
    assert a.expires_ns == T0 + 600 * NS


def test_retry_backoff_doubles_and_caps_at_sixty_seconds_and_gives_up_at_max_attempts() -> None:
    stub = Stub()
    stub.fail = IpcError("down")
    mgr, repo, box = make("approve", stub, max_attempts=9)
    aid = add(repo, "approved", 1)
    waits = []
    for _ in range(8):
        mgr._apply_approved(box["now"])  # noqa: SLF001
        waits.append((mgr._retry_at[aid] - box["now"]) // NS)  # noqa: SLF001
        box["now"] = mgr._retry_at[aid]  # noqa: SLF001
    assert waits == [2, 4, 8, 16, 32, 60, 60, 60]
    assert mgr.counters["retries"] == 8 and mgr.reachable is False and "down" in mgr.last_error
    mgr._apply_approved(box["now"])  # noqa: SLF001  9 回目: 諦める
    a = repo.get_action(aid)
    assert a.status == "failed" and "9 回" in a.error and mgr.counters["failed"] == 1
    assert len([c for c in stub.calls if c[0] == "block"]) == 9
    assert aid not in mgr._attempts and aid not in mgr._retry_at  # noqa: SLF001


def test_retry_waits_until_the_retry_time_inclusive() -> None:
    stub = Stub()
    stub.fail = IpcError("down")
    mgr, repo, box = make("approve", stub)
    add(repo, "approved", 1)
    mgr._apply_approved(box["now"])  # noqa: SLF001
    t = box["now"]
    mgr._apply_approved(t + 2 * NS - 1)  # noqa: SLF001
    assert len(stub.calls) == 1  # まだ
    mgr._apply_approved(t + 2 * NS)  # noqa: SLF001
    assert len(stub.calls) == 2  # ちょうど: 試す


def test_default_attempt_limit_is_eight() -> None:
    stub = Stub()
    stub.fail = IpcError("down")
    mgr, repo, box = make("approve", stub)
    aid = add(repo, "approved", 1)
    for _ in range(7):
        mgr._apply_approved(box["now"])  # noqa: SLF001
        box["now"] = mgr._retry_at[aid]  # noqa: SLF001
    assert repo.get_action(aid).status == "approved"
    mgr._apply_approved(box["now"])  # noqa: SLF001
    assert repo.get_action(aid).status == "failed" and mgr.counters["failed"] == 1


def test_permanent_error_fails_at_once_and_marks_the_responder_reachable() -> None:
    stub = Stub()
    stub.fail = ResponderError("refused", "保護対象です")
    mgr, repo, box = make("approve", stub)
    aid = add(repo, "approved", 1)
    mgr._apply_approved(box["now"])  # noqa: SLF001
    a = repo.get_action(aid)
    assert a.status == "failed" and "保護対象" in a.error and a.actor == "manager" and mgr.reachable is True
    assert [e.event for e in repo.query_audit(0, 10)] == ["apply_failed"]


def test_transient_responder_error_is_retried_not_failed() -> None:
    stub = Stub()
    stub.fail = ResponderError("backend", "nft が壊れています")
    mgr, repo, box = make("approve", stub)
    aid = add(repo, "approved", 1)
    mgr._apply_approved(box["now"])  # noqa: SLF001
    assert repo.get_action(aid).status == "approved" and mgr.counters["retries"] == 1 and mgr.reachable is True


def test_apply_cancelled_while_applying_undoes_the_block() -> None:
    class Racing(Stub):
        def block(self, *a, **k):
            r = super().block(*a, **k)
            for x in repo.query_actions(["approved"], 10):  # 適用している間に、却下された
                repo.update_action(x.id, ["approved"], "rejected", box["now"], actor="cli:t")
            return r

    stub = Racing()
    mgr, repo, box = make("approve", stub)
    aid = add(repo, "approved", 1)
    mgr._apply_approved(box["now"])  # noqa: SLF001
    assert repo.get_action(aid).status == "rejected" and mgr.counters["applied_then_cancelled"] == 1 and mgr.counters["applied"] == 0
    assert [c[0] for c in stub.calls] == ["block", "unblock"]
    assert [e.event for e in repo.query_audit(0, 10)] == ["apply_cancelled"]


def test_removal_retry_waits_and_permanent_error_fails() -> None:
    stub = Stub()
    stub.fail = IpcError("down")
    mgr, repo, box = make("approve", stub)
    aid = add(repo, "removing", 1, expires=T0 + 600 * NS)
    mgr._apply_removing(box["now"])  # noqa: SLF001
    t = box["now"]
    mgr._apply_removing(t + 2 * NS - 1)  # noqa: SLF001
    assert len(stub.calls) == 1
    mgr._apply_removing(t + 2 * NS)  # noqa: SLF001
    assert len(stub.calls) == 2 and repo.get_action(aid).status == "removing"
    stub.fail = ResponderError("refused", "x")
    mgr._apply_removing(t + 10 * NS)  # noqa: SLF001
    a = repo.get_action(aid)
    assert a.status == "failed" and [e.event for e in repo.query_audit(0, 10)] == ["remove_failed"]


def test_removal_success_clears_attempts() -> None:
    stub = Stub()
    mgr, repo, box = make("approve", stub)
    aid = add(repo, "removing", 1, expires=T0 + 600 * NS)
    mgr._attempts[aid] = 3  # noqa: SLF001
    mgr._apply_removing(box["now"])  # noqa: SLF001
    assert repo.get_action(aid).status == "removed" and aid not in mgr._attempts  # noqa: SLF001
    assert repo.get_action(aid).actor == "manager"


# ---------------------------------------------------------------- 期限切れ・照合
def test_applied_expires_exactly_at_expires_ns_and_counts_once() -> None:
    mgr, repo, box = make("approve", Stub())
    due = add(repo, "applied", 1, expires=T0)
    later = add(repo, "applied", 2, expires=T0 + 1)
    unset = add(repo, "applied", 3, expires=0)
    mgr._expire_applied(box["now"])  # noqa: SLF001
    assert (repo.get_action(due).status, repo.get_action(later).status, repo.get_action(unset).status) == ("expired", "applied", "applied")
    assert mgr.counters["expired"] == 1


def test_reconcile_runs_exactly_at_the_interval_and_vanished_margin_is_five_seconds() -> None:
    stub = Stub()
    mgr, repo, box = make("approve", stub, reconcile_interval_s=30.0)
    exact = add(repo, "applied", 1, expires=T0 + 5 * NS)  # 期限の 5 秒前ちょうど: 消えても、期限切れ間近として扱う
    soon = add(repo, "applied", 2, expires=T0 + 5 * NS + 1)  # 5 秒を超えて残る: 期限前に消えた
    stub.present = []
    mgr._reconcile(box["now"])  # noqa: SLF001
    assert repo.get_action(exact).status == "applied" and repo.get_action(soon).status == "removed"
    assert mgr.counters["vanished"] == 1 and repo.get_action(soon).actor == "reconcile"
    n = len([c for c in stub.calls if c[0] == "entries"])
    mgr._reconcile(box["now"] + 30 * NS - 1)  # noqa: SLF001
    assert len([c for c in stub.calls if c[0] == "entries"]) == n  # 間隔の内
    mgr._reconcile(box["now"] + 30 * NS)  # noqa: SLF001
    assert len([c for c in stub.calls if c[0] == "entries"]) == n + 1  # ちょうど: 照合する


def test_reconcile_counts_unknown_entries_and_marks_unreachable_on_failure() -> None:
    stub = Stub()
    mgr, repo, box = make("approve", stub)
    add(repo, "applied", 1, expires=T0 + 600 * NS)
    stub.present = [{"dir": "in", "addr": "203.0.0.2"}, {"dir": "out", "addr": "198.51.100.1"}]
    mgr._reconcile(box["now"])  # noqa: SLF001
    assert mgr.unknown_entries == 1 and mgr.status()["unknown_entries"] == 1
    stub.fail = IpcError("down")
    mgr._reconcile(box["now"] + 31 * NS)  # noqa: SLF001
    assert mgr.reachable is False and mgr.health_disabled() == ("response:responder_unreachable",)


def test_health_disabled_only_in_operating_modes_and_when_unreachable() -> None:
    mgr, _, _ = make("approve", Stub())
    assert mgr.health_disabled() == ()  # 未確認(None)は、止まっているとは言わない
    mgr.reachable = False
    assert mgr.health_disabled() == ("response:responder_unreachable",)
    mgr.mode = "dry_run"
    assert mgr.health_disabled() == ()


def test_status_cache_and_shape() -> None:
    mgr, repo, _ = make("approve", Stub())
    add(repo, "pending", 1)
    first = mgr.status(max_age_s=60.0)
    add(repo, "pending", 2)
    assert mgr.status(max_age_s=60.0) is first and first["pending"] == 1  # 期間内は、前回の結果
    assert mgr.status()["pending"] == 2  # 0 秒なら、数え直す
    assert set(mgr.status()) >= {"mode", "effective_mode", "reachable", "last_error", "pending", "approved", "applied", "failed", "queue_dropped", "counters", "problems"}


def test_status_survives_an_unreadable_database() -> None:
    mgr, repo, _ = make("approve", Stub())
    repo.query_actions = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db"))  # type: ignore[method-assign]
    s = mgr.status()
    assert s["pending"] is None and s["mode"] == "approve"


def test_touch_records_and_clips_the_last_error() -> None:
    mgr, _, _ = make("approve", Stub())
    mgr._touch(False, "e" * 1000)  # noqa: SLF001
    assert mgr.reachable is False and len(mgr.last_error) == 200
    mgr._touch(True)  # noqa: SLF001
    assert mgr.reachable is True and mgr.last_error == ""


def test_queue_drops_oldest_when_full_and_counts() -> None:
    from netsentinel.response.manager import QUEUE_MAX

    mgr, _, _ = make("dry_run")
    assert QUEUE_MAX == 1024
    for i in range(QUEUE_MAX + 3):
        mgr.on_alert(alert(src=f"203.0.{i // 250}.{i % 250 + 1}"))
    assert mgr.queue_dropped == 3 and len(mgr._queue) == QUEUE_MAX  # noqa: SLF001
    assert mgr._queue[0].src == "203.0.0.4"  # noqa: SLF001  古い方から捨てる


@pytest.mark.parametrize("mode", ["off"])
def test_off_mode_never_queues(mode) -> None:
    mgr, _, _ = make(mode)
    mgr.on_alert(alert())
    assert len(mgr._queue) == 0 and mgr.queue_dropped == 0  # noqa: SLF001
