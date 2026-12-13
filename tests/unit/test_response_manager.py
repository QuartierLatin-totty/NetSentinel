"""対応マネージャ: 提案 → 承認 → 適用 → 期限切れ・解除 → 照合 の状態遷移。実物の responder Handler(+ FakeBackend)と、進める時計で。"""

from __future__ import annotations

import pytest
from response_helpers import DNS, FACTS, GATEWAY, LOCAL, NS, Clock, HandlerClient, alert, cfg, responder_handler

from netsentinel.core.models import ACTIVE_STATUSES, Severity
from netsentinel.core.models.response import ALLOWED_TRANSITIONS
from netsentinel.response import actions
from netsentinel.response.actions import ActionError
from netsentinel.response.config import ResponseConfig, RuleConfig
from netsentinel.response.manager import ResponseManager
from netsentinel.storage import MemoryRepository

SCAN = dict(detector="port_scan", kind="vertical", sev=Severity.HIGH, dst=LOCAL)


class World:
    def __init__(self, mode="approve", repo=None, **cfgkw) -> None:
        self.clock = Clock()
        self.repo = repo or MemoryRepository()
        self.repo.migrate()
        self.handler, self.backend = responder_handler(self.clock)
        self.client = HandlerClient(self.handler)
        self.cfg = cfg(mode=mode, **cfgkw)
        self.mgr = ResponseManager(self.cfg, self.repo, self.client, facts=lambda: FACTS, clock_ns=self.clock, start=False, max_attempts=4)

    def feed(self, **kw) -> None:
        self.mgr.on_alert(alert(ts=self.clock.ns, **{**SCAN, **kw}))
        self.mgr.tick(self.clock.ns)

    def tick(self, seconds: float = 0) -> None:
        self.clock.advance(seconds)
        self.mgr.tick(self.clock.ns)

    def actions(self, *statuses):
        return self.repo.query_actions(list(statuses) or None, 1000)

    def events(self):
        return [e.event for e in reversed(self.repo.query_audit(0, 1000))]


def test_approve_mode_full_life_cycle() -> None:
    w = World()
    w.feed(src="203.0.113.9")
    [a] = w.actions()
    assert (a.status, a.direction, a.addr, a.source, a.detector, a.actor) == ("pending", "in", "203.0.113.9", "alert", "port_scan", "")
    assert w.backend.list() == []  # 承認までは、何も遮断しない
    w.tick(5)
    assert w.backend.list() == []
    actions.approve(w.repo, w.cfg, FACTS, a.id, "cli:me", w.clock.ns)
    w.tick(1)
    [a] = w.actions()
    assert a.status == "applied" and a.expires_ns == w.clock.ns + 3600 * NS and a.actor == "cli:me"
    assert [(e.direction, e.addr) for e in w.backend.list()] == [("in", "203.0.113.9")]
    w.tick(3600)  # 期限: カーネル(偽)も、記録も、同じ時刻に解除される
    assert w.backend.list() == [] and w.actions()[0].status == "expired"
    assert w.events() == ["proposed", "approved", "applied", "expired"]


def test_auto_mode_applies_without_approval_but_with_the_same_guards() -> None:
    w = World("auto")
    w.feed(src="203.0.113.9")
    [a] = w.actions()
    assert a.status == "applied" and a.actor == "auto" and len(w.backend.list()) == 1
    w.feed(src=GATEWAY)  # 保護アドレスは、自動でも遮断しない
    w.feed(src="203.0.113.10", dst="10.0.0.99")  # 自分宛てでない
    w.feed(src=DNS)
    assert len(w.actions()) == 1 and [e for e in w.events() if e == "refused"] == ["refused", "refused"]


def test_dry_run_records_but_never_contacts_the_responder() -> None:
    w = World("dry_run")
    w.mgr.client = None
    w.feed(src="203.0.113.9")
    [a] = w.actions()
    assert a.status == "dry_run" and w.client.log == []
    w.feed(src="203.0.113.9")  # 同じ提案は、期間内に 1 回だけ
    assert len(w.actions()) == 1
    w.tick(3601)
    w.feed(src="203.0.113.9")
    assert len(w.actions()) == 2


def test_mode_off_does_nothing_and_approve_needs_a_client() -> None:
    w = World("off")
    w.feed(src="203.0.113.9")
    assert w.actions() == [] and w.mgr.status()["effective_mode"] == "off"
    with pytest.raises(ValueError):
        ResponseManager(cfg(mode="approve"), MemoryRepository(), None)
    with pytest.raises(ValueError):
        ResponseManager(cfg(), MemoryRepository(), None, mode="bogus")


def test_duplicates_are_suppressed_while_active_but_allowed_after_it_ends() -> None:
    w = World()
    w.feed(src="203.0.113.9")
    w.feed(src="203.0.113.9")
    assert len(w.actions()) == 1 and w.mgr.counters["skip:duplicate"] == 1
    actions.reject(w.repo, w.actions()[0].id, "cli:me", w.clock.ns)
    w.feed(src="203.0.113.9")
    assert len(w.actions()) == 2


def test_pending_that_nobody_approves_expires_and_cannot_be_approved_late() -> None:
    w = World(pending_timeout_s=120)
    w.feed(src="203.0.113.9")
    aid = w.actions()[0].id
    w.tick(121)
    assert w.actions()[0].status == "expired" and "pending_expired" in w.events()
    with pytest.raises(ActionError, match="expired"):
        actions.approve(w.repo, w.cfg, FACTS, aid, "cli:me", w.clock.ns)
    w2 = World(pending_timeout_s=120)
    w2.feed(src="203.0.113.9")
    w2.clock.advance(121)  # tick の前に、承認が来た場合も、期限は守られる
    with pytest.raises(ActionError, match="期限"):
        actions.approve(w2.repo, w2.cfg, FACTS, w2.actions()[0].id, "cli:me", w2.clock.ns)


def test_approval_rechecks_safety_so_a_stale_proposal_for_a_now_protected_address_is_rejected() -> None:
    w = World()
    w.feed(src="203.0.113.77")
    aid = w.actions()[0].id
    from netsentinel.response.safety import HostFacts

    facts_now = HostFacts(local=FACTS.local, gateways=("203.0.113.77",), dns=())  # 提案のあとで、ゲートウェイが変わった
    with pytest.raises(ActionError, match="保護"):
        actions.approve(w.repo, w.cfg, facts_now, aid, "cli:me", w.clock.ns)
    assert w.actions()[0].status == "rejected" and "refused" in w.events()


def test_reject_and_unblock() -> None:
    w = World("auto")
    w.feed(src="203.0.113.9")
    [a] = w.actions()
    with pytest.raises(ActionError):
        actions.reject(w.repo, a.id, "cli:me", w.clock.ns)  # 適用済みは reject ではなく unblock
    actions.request_unblock(w.repo, a.id, "cli:me", w.clock.ns)
    w.tick(1)
    assert w.actions()[0].status == "removed" and w.backend.list() == [] and w.events()[-2:] == ["unblock_requested", "removed"]
    with pytest.raises(ActionError):
        actions.request_unblock(w.repo, a.id, "cli:me", w.clock.ns)
    with pytest.raises(ActionError):
        actions.approve(w.repo, w.cfg, FACTS, 99999, "cli:me", w.clock.ns)


def test_responder_down_keeps_the_action_approved_and_retries_with_backoff_then_fails() -> None:
    w = World("auto")
    w.client.down = True
    w.feed(src="203.0.113.9")
    assert w.actions()[0].status == "approved" and w.mgr.reachable is False and w.mgr.health_disabled() == ("response:responder_unreachable",)
    n = len(w.client.log)
    w.tick(0.5)
    assert len(w.client.log) == n  # 待ち時間の内は、再試行しない
    w.client.down = False
    w.tick(10)
    assert w.actions()[0].status == "applied" and w.mgr.reachable is True and w.mgr.health_disabled() == ()
    w2 = World("auto")
    w2.client.down = True
    w2.feed(src="203.0.113.9")
    for _ in range(10):
        w2.tick(70)
    [a] = w2.actions()
    assert a.status == "failed" and "回試しました" in a.error and "apply_failed" in w2.events()


def test_permanent_refusal_from_the_responder_fails_immediately_without_retries() -> None:
    w = World("auto", ttl_s=7200)
    w.handler._cfg = type(w.handler._cfg)(w.handler._cfg.socket_path, w.handler._cfg.allowed_uids, (), 3600, 256, 600)  # noqa: SLF001 - responder の上限 1 時間
    w.feed(src="203.0.113.9")
    [a] = w.actions()
    assert a.status == "failed" and "上限" in a.error and len(w.client.calls("block")) == 1


def test_responder_independently_refuses_even_if_core_misjudges() -> None:
    """core の安全判定を素通りさせる(facts が空)状態でも、responder が自分の事実で拒否し、記録は failed になる。"""
    w = World("auto")
    from netsentinel.response.safety import HostFacts

    w.mgr._facts = HostFacts(local=(LOCAL,), gateways=(), dns=())  # noqa: SLF001 - core はゲートウェイを知らない
    w.mgr._facts_at = w.clock.ns  # noqa: SLF001
    w.feed(src=GATEWAY)
    [a] = w.actions()
    assert a.status == "failed" and w.backend.list() == [] and "保護" in a.error


def test_cancel_during_apply_undoes_the_block() -> None:
    w = World()
    w.feed(src="203.0.113.9")
    aid = w.actions()[0].id
    actions.approve(w.repo, w.cfg, FACTS, aid, "cli:me", w.clock.ns)
    real_block = w.client.block

    def block_then_reject(*a, **kw):
        out = real_block(*a, **kw)
        actions.reject(w.repo, aid, "cli:other", w.clock.ns)  # 適用している最中に、別の人が却下した
        return out

    w.client.block = block_then_reject  # type: ignore[method-assign]
    w.tick(1)
    assert w.actions()[0].status == "rejected" and w.backend.list() == [] and "apply_cancelled" in w.events()


def test_limits_do_not_create_rows_and_are_audited_once_a_minute() -> None:
    w = World("approve", max_active=3, max_per_hour=100)
    for i in range(10):
        w.feed(src=f"203.0.113.{i + 1}")
    assert len(w.actions()) == 3 and w.mgr.counters["limit"] == 7 and w.events().count("limit_reached") == 1
    w2 = World("approve", max_active=100, max_per_hour=2)
    for i in range(5):
        w2.feed(src=f"203.0.113.{i + 1}")
    assert len(w2.actions()) == 2
    w2.tick(3601)  # 1 時間たてば、また提案できる(承認待ちは期限切れで、数は減る)
    w2.feed(src="203.0.113.50")
    assert len(w2.actions()) == 3


def test_flood_of_spoofed_sources_cannot_grow_the_database_without_bound() -> None:
    w = World("dry_run", max_per_hour=50)
    w.mgr.client = None
    for i in range(2000):
        w.feed(src=f"203.0.{(i >> 8) + 1}.{(i & 255) + 1}")
    assert len(w.actions()) == 50 and len(w.repo.query_audit(0, 10_000)) <= 52


def test_reconcile_marks_vanished_blocks_and_counts_unknown_entries() -> None:
    w = World("auto")
    w.feed(src="203.0.113.9")
    w.client.block("in", "198.51.100.200", 60)  # 手動の nft など、記録に無い遮断
    w.backend.remove("in", "203.0.113.9")  # 記録にある遮断が、期限前に消えた
    w.tick(31)
    assert w.actions()[0].status == "removed" and "vanished" in w.events() and w.mgr.unknown_entries == 1
    assert [e.addr for e in w.backend.list()] == ["198.51.100.200"]  # 照合は、再適用も削除もしない


def test_restart_picks_up_where_it_left_off() -> None:
    w = World("auto")
    w.feed(src="203.0.113.9")
    w.mgr.close()
    mgr2 = ResponseManager(w.cfg, w.repo, w.client, facts=lambda: FACTS, clock_ns=w.clock, start=False)
    w.clock.advance(10)
    mgr2.tick(w.clock.ns)
    assert w.actions()[0].status == "applied" and len(w.backend.list()) == 1  # 二重に適用されず、記録も壊れない
    w.clock.advance(3600)
    mgr2.tick(w.clock.ns)
    assert w.actions()[0].status == "expired"


def test_core_down_for_a_long_time_blocks_still_expire_by_the_kernel_clock() -> None:
    w = World("auto")
    w.feed(src="203.0.113.9")
    w.clock.advance(3601)  # core は動いていない間(tick が呼ばれない)に、期限が来る
    assert w.backend.list() == []
    w.tick()
    assert w.actions()[0].status == "expired"


def test_queue_is_bounded_and_on_alert_is_non_blocking() -> None:
    w = World()
    for i in range(5000):
        w.mgr.on_alert(alert(src=f"203.0.{i >> 8}.{i & 255}", dst=LOCAL))
    assert w.mgr.queue_dropped == 5000 - 1024 and w.client.log == [] and w.actions() == []


def test_step_failure_is_isolated_and_counted() -> None:
    w = World("auto")
    w.feed(src="203.0.113.9")
    orig = w.repo.query_actions
    calls = {"n": 0}

    def flaky(statuses=None, *a, **kw):
        calls["n"] += 1
        if statuses == ["pending"]:
            raise RuntimeError("db down")
        return orig(statuses, *a, **kw)

    w.repo.query_actions = flaky  # type: ignore[method-assign]
    w.tick(3601)  # pending の確認が失敗しても、期限切れの解除は行われる
    assert w.mgr.counters["step_errors"] >= 1 and "db down" in w.mgr.last_step_error
    w.repo.query_actions = orig  # type: ignore[method-assign]
    assert w.actions()[0].status == "expired"


def test_status_for_the_api_is_cached_and_survives_a_broken_db() -> None:
    w = World()
    w.feed(src="203.0.113.9")
    st = w.mgr.status()
    assert st["mode"] == "approve" and st["pending"] == 1 and st["applied"] == 0 and st["reachable"] is True
    w.repo.query_actions = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x"))  # type: ignore[method-assign]
    assert w.mgr.status(max_age_s=60)["pending"] == 1  # 使い回し
    assert w.mgr.status()["pending"] is None  # 数えられないときは None(画面は止まらない)


def test_manual_block_goes_through_the_same_guards() -> None:
    w = World()
    a = actions.manual_block(w.repo, w.cfg, FACTS, "out", "198.51.100.5", 600, "手動", "cli:me", w.clock.ns)
    assert a.status == "approved" and a.source == "manual" and a.actor == "cli:me"
    w.tick(1)
    assert w.actions()[0].status == "applied"
    for addr, why in ((GATEWAY, "保護"), ("127.0.0.1", "ループバック"), ("10.0.0.0/8", "単一"), ("198.51.100.5", "進行中")):
        with pytest.raises(ActionError, match=why):
            actions.manual_block(w.repo, w.cfg, FACTS, "out", addr, 600, "x", "cli:me", w.clock.ns)
    with pytest.raises(ActionError):
        actions.manual_block(w.repo, w.cfg, FACTS, "sideways", "198.51.100.6", 600, "x", "cli:me", w.clock.ns)
    with pytest.raises(ActionError):
        actions.manual_block(w.repo, w.cfg, FACTS, "in", "198.51.100.6", 5, "x", "cli:me", w.clock.ns)
    with pytest.raises(ActionError, match="mode"):
        actions.manual_block(w.repo, cfg(mode="dry_run"), FACTS, "in", "198.51.100.6", 600, "x", "cli:me", w.clock.ns)


def test_every_status_change_follows_the_transition_table() -> None:
    """どんな順序で操作しても、記録の状態は ALLOWED_TRANSITIONS の外に出ない(監視用の Repository で、遷移を全部検査する)。"""
    seen: list[tuple[str, str]] = []

    class Spy(MemoryRepository):
        def update_action(self, action_id, from_statuses, status, now_ns, **fields):
            before = self.get_action(action_id)
            ok = super().update_action(action_id, from_statuses, status, now_ns, **fields)
            if ok:
                seen.append((before.status, status))
            return ok

    import random

    rng = random.Random(5)
    for mode in ("approve", "auto"):
        w = World(mode, repo=Spy(), max_active=50, max_per_hour=500)
        for step in range(300):
            op = rng.random()
            if op < 0.4:
                w.feed(src=f"203.0.113.{rng.randint(1, 30)}")
            elif op < 0.55:
                w.client.down = rng.random() < 0.5
            else:
                acts = w.actions()
                if acts:
                    a = rng.choice(acts)
                    try:
                        rng.choice([lambda: actions.approve(w.repo, w.cfg, FACTS, a.id, "u", w.clock.ns), lambda: actions.reject(w.repo, a.id, "u", w.clock.ns),
                                    lambda: actions.request_unblock(w.repo, a.id, "u", w.clock.ns)])()
                    except ActionError:
                        pass
            w.tick(rng.choice([0, 1, 30, 400, 3700]))
    assert seen and all(new in ALLOWED_TRANSITIONS[old] for old, new in seen)
    assert {("pending", "approved"), ("approved", "applied"), ("applied", "expired")} <= set(seen)


def test_dry_run_with_real_storage_blocks_nothing_even_for_approved_rows() -> None:
    """dry_run / off では、DB に approved の行があっても(手で入れた・モードを下げた)、responder には何も送らない。"""
    w = World("dry_run")
    w.mgr.client = w.client
    w.repo.insert_action(__import__("netsentinel.core.models", fromlist=["ActionRecord"]).ActionRecord(0, w.clock.ns, w.clock.ns, "approved", "in", "203.0.113.9", 60))
    w.tick(5)
    assert w.client.log == [] and w.backend.list() == []


def test_active_statuses_constant_matches_the_dedupe_view() -> None:
    assert set(ACTIVE_STATUSES) == {"pending", "approved", "applied", "removing"}


def test_unused_rule_config_is_respected() -> None:
    w = World(port_scan=RuleConfig(False, 1, 0))
    w.feed(src="203.0.113.9")
    assert w.actions() == [] and w.mgr.counters["skip:disabled"] == 1
    assert isinstance(w.cfg, ResponseConfig)
