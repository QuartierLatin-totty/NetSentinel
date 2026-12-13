"""上限付き Top-N: メモリが頭打ちであること、誤差の保証(真の値 ≤ count、count − error ≤ 真の値)、窓の期限切れ。"""

from __future__ import annotations

import random
from collections import Counter

import pytest

from netsentinel.stats import BoundedCounter, WindowedTop

NS = 1_000_000_000


# ---------------------------------------------------------------- BoundedCounter
def test_exact_while_distinct_keys_fit() -> None:
    c: BoundedCounter[str] = BoundedCounter(10)
    truth: Counter[str] = Counter()
    rng = random.Random(1)
    for _ in range(5000):
        key = f"k{rng.randrange(20)}"  # 20 種類 = 2 × capacity ちょうど。刈り込まれない
        n = rng.randrange(1, 9)
        c.add(key, n)
        truth[key] += n
    assert c.items() == dict(truth) and c.floor == 0 and c.errors() == {} and c.prunes == 0
    assert c.total == sum(truth.values())


def test_prunes_when_exceeding_twice_capacity_and_records_the_floor() -> None:
    c: BoundedCounter[int] = BoundedCounter(2)
    for key, n in ((1, 10), (2, 8), (3, 6), (4, 4)):
        c.add(key, n)
    assert len(c) == 4 and c.prunes == 0
    c.add(5, 1)  # 5 種類 > 2 × 2 → 刈り込む。残るのは多い 2 つ(1, 2)。落としたもの(3: 6, 4: 4, 5: 1)の最大 6 が floor
    assert c.prunes == 1 and set(c.items()) == {1, 2} and c.floor == 6
    c.add(9, 1)  # 刈り込み後の新顔は floor から数え始め、floor を error として覚える
    assert c.items()[9] == 7 and c.error(9) == 6
    assert c.error(1) == 0  # 刈り込み前から居るキーは正確


@pytest.mark.parametrize("seed", range(8))
def test_error_bounds_hold_for_every_key_under_skewed_load(seed: int) -> None:
    rng = random.Random(seed)
    cap = 16
    c: BoundedCounter[int] = BoundedCounter(cap)
    truth: Counter[int] = Counter()
    for _ in range(30_000):
        # Zipf 風: 小さい番号ほど頻出。種類は 3000 あり、capacity を大きく超える
        key = min(int(rng.paretovariate(0.8)), 3000)
        n = rng.randrange(1, 5)
        c.add(key, n)
        truth[key] += n
    assert len(c) <= 2 * cap + 1  # メモリは頭打ち(刈り込み直前の +1 まで)
    assert c.total == sum(truth.values())  # 刈り込みは合計に影響しない
    for key, est in c.items().items():
        assert est - c.error(key) <= truth[key] <= est, key  # 真の値 ∈ [count - error, count]
    for key, true in truth.items():
        if key not in c.items():
            assert true <= c.floor, key  # 持っていないキーの真の値は floor 以下
    # 頻出の上位は、ほぼ確実に残る(Zipf では 1 番が最頻)
    assert max(truth, key=truth.get) in c.items()


def test_flood_of_unique_keys_keeps_memory_bounded_and_heavy_hitter_survives() -> None:
    c: BoundedCounter[int] = BoundedCounter(64)
    rng = random.Random(7)
    heavy = -1
    for i in range(200_000):
        c.add(heavy if rng.random() < 0.3 else i)  # 30% は同じキー、残りは毎回違うキー(ランダム送信元アドレスの flood)
        assert len(c) <= 2 * 64 + 1
    top = max(c.items().items(), key=lambda kv: kv[1])
    assert top[0] == heavy
    assert abs(top[1] - 0.3 * 200_000) < 0.05 * 200_000  # 上限として、実際の値に近い
    assert c.prunes > 100


def test_add_with_weights_and_validation() -> None:
    with pytest.raises(ValueError):
        BoundedCounter(0)
    c: BoundedCounter[str] = BoundedCounter(1)
    c.add("a", 1500)
    c.add("a", 40)
    assert c.items() == {"a": 1540} and c.total == 1540


# ---------------------------------------------------------------- WindowedTop
def test_top_orders_by_count_then_key_and_limits_n() -> None:
    w: WindowedTop[str] = WindowedTop(100, 10, 6)
    for key, n in (("b", 5), ("a", 5), ("c", 9), ("d", 1)):
        w.add(NS, key, n)
    assert w.top(3) == [("c", 9, 0), ("a", 5, 0), ("b", 5, 0)]
    assert w.top(0) == [] and w.top(-1) == []
    assert WindowedTop(10, 10, 6).top(5) == []  # 空


def test_window_expires_old_buckets() -> None:
    w: WindowedTop[str] = WindowedTop(100, 10, 3)  # 10 秒 × 3 本 = 直近 30 秒
    w.add(5 * NS, "old", 100)   # バケット 0
    w.add(15 * NS, "mid", 10)   # バケット 1
    w.add(25 * NS, "new", 1)    # バケット 2
    assert {k for k, *_ in w.top(10)} == {"old", "mid", "new"} and w.total == 111
    w.add(35 * NS, "newer", 1)  # バケット 3 → バケット 0 が窓から外れる
    assert {k for k, *_ in w.top(10)} == {"mid", "new", "newer"} and w.total == 12
    w.advance(200 * NS)  # 時間だけが進む(パケットが無い): すべて外れる
    assert w.top(10) == []
    assert w.total == 0


def test_boundary_of_the_window_is_exact() -> None:
    w: WindowedTop[str] = WindowedTop(10, 10, 2)  # 直近 20 秒(バケット 2 本)
    w.add(0, "x", 1)            # バケット 0
    w.add(10 * NS, "y", 1)      # バケット 1: 0 はまだ窓の中
    assert w.total == 2
    w.advance(20 * NS)          # バケット 2: 0 が外れる(窓 = バケット 1 と 2)
    assert w.total == 1 and [k for k, *_ in w.top(5)] == ["y"]


def test_late_events_are_added_to_the_newest_bucket_not_lost() -> None:
    w: WindowedTop[str] = WindowedTop(10, 10, 3)
    w.add(100 * NS, "a", 1)
    w.add(5 * NS, "late", 7)  # 時計が戻ったイベント: 失わず、いまのバケットに入る
    assert w.total == 8 and dict((k, c) for k, c, _ in w.top(5)) == {"a": 1, "late": 7}


def test_time_never_goes_backwards() -> None:
    w: WindowedTop[str] = WindowedTop(10, 10, 3)
    w.add(100 * NS, "a")
    w.advance(10 * NS)  # 巻き戻しは無視
    assert w.total == 1


def test_merge_across_buckets_sums_counts_and_errors_and_keeps_bounds() -> None:
    rng = random.Random(3)
    cap = 8
    w: WindowedTop[int] = WindowedTop(cap, 10, 4)
    truth: Counter[int] = Counter()
    for i in range(20_000):
        t = (i // 500) * 10 * NS + 1  # 40 バケット分。窓は直近 4 本
        key = min(int(rng.paretovariate(0.9)), 400)
        w.add(t, key)
    # 窓の中だけの真の値を、独立に数え直す
    rng = random.Random(3)
    for i in range(20_000):
        bucket = i // 500
        key = min(int(rng.paretovariate(0.9)), 400)
        if bucket >= 39 - 3:
            truth[key] += 1
    assert w.total == sum(truth.values())
    top = w.top(1000)
    for key, count, err in top:
        assert count - err <= truth[key] <= count, key
    kept = {k for k, *_ in top}
    for key, true in truth.items():
        if key not in kept:
            # 保持されていないキーは、どのバケットの floor の合計も超えない(上位にもならない)
            assert true <= sum(c.floor for _, c in w._ring)  # noqa: SLF001
    assert truth.most_common(1)[0][0] in kept


def test_exact_when_few_distinct_keys_across_buckets() -> None:
    w: WindowedTop[str] = WindowedTop(50, 10, 6)
    truth: Counter[str] = Counter()
    for i in range(600):
        key = f"h{i % 7}"
        w.add(i * NS // 10, key, 3)  # 60 秒ぶん、7 種類
        truth[key] += 3
    assert {k: (c, e) for k, c, e in w.top(100)} == {k: (v, 0) for k, v in truth.items()}


@pytest.mark.parametrize("args", [(0, 10, 6), (10, 0, 6), (10, 10, 0)])
def test_windowed_top_validation(args) -> None:
    with pytest.raises(ValueError):
        WindowedTop(*args)


def test_pruning_also_drops_error_entries_of_dropped_keys() -> None:
    """error の辞書も刈り込む(消さないと、攻撃でキーが増えるたびに辞書だけが育つ = メモリの上限が破れる)。"""
    c: BoundedCounter[int] = BoundedCounter(8)
    for i in range(50_000):
        c.add(i)
        assert len(c.errors()) <= len(c)
    assert len(c) <= 17


def test_ties_are_ordered_by_key_deterministically() -> None:
    w: WindowedTop[str] = WindowedTop(1000, 10, 3)
    keys = [f"k{i:03d}" for i in range(60)]
    for key in reversed(keys):  # 逆順に入れても、同数なら key の昇順
        w.add(NS, key, 5)
    assert [k for k, *_ in w.top(60)] == keys


def test_repeated_advance_within_the_same_bucket_keeps_one_counter() -> None:
    w: WindowedTop[str] = WindowedTop(10, 10, 3)
    w.add(NS, "a")
    for _ in range(20):
        w.advance(2 * NS)   # 同じバケットの中で、時間だけ何度進めても
        w.advance(NS)
    assert len(w._ring) == 1 and w.total == 1  # noqa: SLF001  新しい集計を作り直さない(窓の本数が膨らまない・データが割れない)
