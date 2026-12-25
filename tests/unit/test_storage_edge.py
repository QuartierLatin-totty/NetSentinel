"""ミューテーションテストで見つかった、境界・順序・回復の確認(StorageWriter / TrafficPersister)。"""

from __future__ import annotations

from storage_helpers import NS, mkflow
from test_storage_writer import FakeClock, ScriptedRepo, stored_ids, writer

from netsentinel.core.models import Counters, FlowQuery
from netsentinel.storage.traffic import TrafficPersister


def make():
    repo = ScriptedRepo()
    repo.migrate()
    return repo, repo.start_run(1), FakeClock()


def test_backoff_stops_growing_at_the_maximum() -> None:
    repo, run, clock = make()
    repo.retryable_failures = 10**9
    w = writer(repo, run, clock, backoff_initial_s=1.0, backoff_max_s=4.0)
    for i in range(10):
        w.on_flow(mkflow(i))
    waits = []
    for _ in range(6):
        w.pump(clock())  # 失敗する
        t0 = clock.t
        wait = None
        for k in range(1, 200):  # 0.1 秒刻みで、次に再試行される(= repo が呼ばれる)までの待ちを測る
            before = len(repo.calls)
            w.pump(t0 + k * 0.1)
            if len(repo.calls) > before:
                wait = k * 0.1
                break
        assert wait is not None
        waits.append(round(wait, 1))
        clock.t = t0 + wait
    assert waits[:3] == [1.0, 2.0, 4.0] and waits[3:] == [4.0, 4.0, 4.0]  # 1 → 2 → 4 → 以後は上限の 4 のまま


def test_requeue_over_capacity_drops_the_oldest_requeued_and_counts_them() -> None:
    """DB に書いている間に、取り込み側が溜め続けて、戻す場所が足りない: 溢れた分は数えて捨てる(黙って増やさない)。"""
    repo, run, clock = make()
    w = writer(repo, run, clock, batch_size=10, queue_max=20)
    for i in range(10):
        w.on_flow(mkflow(i, run_end=1_000))
    orig = repo.insert_flows
    state = {"first": True}

    def failing_with_concurrent_producers(run_id, records):
        if state["first"]:
            state["first"] = False
            for j in range(100, 115):  # 書いている間に 15 件が積まれる(上限 20 のうち 15 を使う)
                w.on_flow(mkflow(j, run_end=1_000))
            from netsentinel.core.errors import StorageError

            raise StorageError("lost", retryable=True)
        return orig(run_id, records)

    repo.insert_flows = failing_with_concurrent_producers  # type: ignore[method-assign]
    clock.t += 5
    w.pump(clock())
    s = w.stats()
    assert s.queued == 20 and s.dropped_flows == 5  # 戻せたのは 5 件だけ。残り 5 件は、捨てたと数えている
    clock.t += 100
    while w.pump(clock()):
        clock.t += 100
    # 保存されたのは、戻せた先頭の 5 件(0..4)と、あとから積まれた 15 件。順序(同じ end_ns は挿入順)も保たれる
    assert stored_ids(repo) == [*range(1, 6), *range(101, 116)]
    assert [f.flow_id for f in repo.query_flows(FlowQuery(limit=100))] == [*range(115, 100, -1), *range(5, 0, -1)]


def test_a_fully_rejected_batch_after_an_outage_still_counts_as_recovered() -> None:
    repo, run, clock = make()
    w = writer(repo, run, clock, batch_size=2, backoff_initial_s=1.0)
    repo.retryable_failures = 1
    w.on_flow(mkflow(0))
    w.on_flow(mkflow(1))
    w.pump(clock())
    assert w.stats().down
    repo.poison_flow_ids = {1, 2, 3}
    clock.t += 5
    w.pump(clock())  # DB は応答した(行を受け付けなかっただけ)= 接続は回復している
    s = w.stats()
    assert not s.down and s.rejected == 2 and s.queued == 0


class CountingSource:
    def __init__(self) -> None:
        self.calls = 0

    def minute_counters(self, first_min=None, last_min=None):
        self.calls += 1
        return [(600, Counters(packets_in=1))]


def test_persister_tick_is_cheap_when_no_new_minute_is_due() -> None:
    src = CountingSource()
    p = TrafficPersister(src, lambda row: None, grace_s=0)
    p.tick(700 * NS)  # 分 11 まで確定
    n = src.calls
    for sec in range(701, 719):  # 同じ分の間は、統計(コピーを作る処理)を呼ばない
        p.tick(sec * NS)
    assert src.calls == n
    p.tick(720 * NS)  # 次の分が確定
    assert src.calls == n + 1


def test_concurrent_migrations_from_two_connections_apply_once(tmp_path) -> None:
    """2 つの core が同時に起動して migrate しても、片方が待ち、スキーマは 1 度だけ作られる(読んでから書く処理の、ロック昇格の失敗を避ける)。"""
    import threading

    from netsentinel.storage import SqlRepository, SqliteConnector

    for round_ in range(8):
        db = tmp_path / f"m{round_}.db"
        results, errors = [], []
        barrier = threading.Barrier(2)

        def go() -> None:
            repo = SqlRepository(SqliteConnector(db, busy_timeout_ms=5000))
            barrier.wait()
            try:
                results.append(repo.migrate())
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        ts = [threading.Thread(target=go) for _ in range(2)]
        [t.start() for t in ts]
        [t.join(20) for t in ts]
        assert not errors, errors
        assert sorted(results) == [[], [1, 2, 3, 4, 5, 6, 7]]  # 片方だけが適用し、もう片方は「適用済み」を見る


def test_clean_status_removes_delete_character() -> None:
    from netsentinel.service.systemd import clean_status

    assert clean_status("a\x7fb") == "a b"


def test_write_transactions_take_the_write_lock_at_the_start(tmp_path) -> None:
    """読んでから書く処理の最中に、別の接続が書き込んでも、失敗しない(後から来た方が待つ)。
    先に read ロックだけを取る BEGIN だと、あとの書き込みが SQLITE_BUSY_SNAPSHOT で即失敗する。"""
    import threading
    import time

    from netsentinel.storage import SqlRepository, SqliteConnector

    db = tmp_path / "lock.db"
    a = SqlRepository(SqliteConnector(db, busy_timeout_ms=5000))
    b = SqlRepository(SqliteConnector(db, busy_timeout_ms=5000))
    a.migrate()
    inside = threading.Event()
    other: list = []

    def writer_a() -> None:
        inside.wait(5)
        try:
            other.append(a.start_run(1))  # b が読んでいる最中に、別の接続が書き込もうとする
        except Exception as exc:  # noqa: BLE001
            other.append(exc)

    t = threading.Thread(target=writer_a)
    t.start()

    def work(cur) -> None:
        cur.execute("SELECT COUNT(*) FROM runs")
        cur.fetchone()
        inside.set()
        time.sleep(0.3)  # この間に a が書き込もうとする
        cur.execute("INSERT INTO runs (started_ns) VALUES (2)")

    b._run(work, write=True)  # noqa: SLF001
    t.join(10)
    assert len(other) == 1 and isinstance(other[0], int), other  # a は待って、成功した
    assert a.counts().runs == 2


def test_block_mode_waits_for_the_writer_instead_of_dropping() -> None:
    """pcap の取り込み(オフライン)は、1 行も失ってはいけない: キューが満杯なら、書き込みが追いつくまで待つ。"""
    import threading

    from netsentinel.storage.writer import StorageWriter

    repo = ScriptedRepo()
    repo.migrate()
    run = repo.start_run(1)
    repo.block.clear()  # DB への書き込みが、しばらく固まっている
    w = StorageWriter(repo, run, flush_interval_s=0.01, batch_size=5, queue_max=10, overflow="block", block_timeout_s=30)
    done = threading.Event()

    def producer() -> None:
        for i in range(100):
            w.on_flow(mkflow(i))
        done.set()

    t = threading.Thread(target=producer)
    t.start()
    assert not done.wait(0.3)  # 満杯で、取り込み側が待たされている(捨てていない)
    assert w.stats().dropped_flows == 0
    repo.block.set()  # DB が動き出す
    assert done.wait(10)
    t.join(10)
    w.close(10)
    assert repo.counts().flows == 100 and w.stats().lost == 0


def test_block_mode_gives_up_after_the_timeout_and_counts_the_loss() -> None:
    import time

    from netsentinel.storage.writer import StorageWriter

    repo = ScriptedRepo()
    repo.migrate()
    run = repo.start_run(1)
    repo.block.clear()
    w = StorageWriter(repo, run, flush_interval_s=0.01, batch_size=2, queue_max=2, overflow="block", block_timeout_s=0.3)
    try:
        for i in range(2):
            w.on_flow(mkflow(i))
        time.sleep(0.1)  # 書き込みスレッドが DB で固まる(2 件を持ち出した)
        t0 = time.monotonic()
        for i in range(2, 6):
            w.on_flow(mkflow(i))  # 空きは 2 つ。3 つ目から待たされ、期限で諦める
        elapsed = time.monotonic() - t0
        assert 0.25 <= elapsed < 5
        assert w.stats().dropped_flows >= 1  # 永久に固まらず、捨てて数えた
    finally:
        repo.block.set()
        w.close(10)


def test_block_mode_without_a_thread_behaves_like_drop() -> None:
    from netsentinel.storage.writer import StorageWriter

    repo = ScriptedRepo()
    repo.migrate()
    w = StorageWriter(repo, repo.start_run(1), queue_max=2, batch_size=1, overflow="block", start=False)
    for i in range(4):
        w.on_flow(mkflow(i))  # スレッドが無いと、待っても空かない: 固まらず、数えて捨てる
    assert w.stats().queued == 2 and w.stats().dropped_flows == 2


def test_writer_overflow_validation() -> None:
    import pytest

    from netsentinel.storage import MemoryRepository
    from netsentinel.storage.writer import StorageWriter

    for kw in (dict(overflow="wait"), dict(block_timeout_s=0)):
        with pytest.raises(ValueError):
            StorageWriter(MemoryRepository(), 1, start=False, **kw)


def test_pcap_import_loses_nothing_even_with_a_tiny_queue(tmp_path) -> None:
    from netsentinel.config import AppConfig, StorageSection
    from netsentinel.pcap import PcapNgWriter
    from netsentinel.service import Service
    from test_service import QUIET, read_db
    import analysis_builders as ab
    from test_live import frame

    p = tmp_path / "many.pcapng"
    with PcapNgWriter(p) as w:
        for i in range(600):  # 600 本のフロー
            w.write(frame(1_700_000_000 + i * 0.001, ab.tcp4_frame(b"x", flags=0x10, sport=20000 + i, dport=443)))
    db = tmp_path / "t.db"
    cfg = AppConfig(logging=QUIET, storage=StorageSection(backend="sqlite", path=str(db), flush_interval_s=0.01, batch_size=5, queue_max=10))
    svc = Service(cfg, pcap=p, install_signals=False)
    assert svc.run() == 0
    assert svc.writer.stats().lost == 0 and read_db(db).counts().flows == 600  # 取り込みでは、キューが小さくても 1 本も落ちない
