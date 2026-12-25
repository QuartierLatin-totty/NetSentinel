"""JA4 の集計・保存・検知(Step 20): TlsStore の上限と保存、学習期間、検知器の種類、一覧ファイル、DB の往復、自動対応に繋がらないこと。"""

from __future__ import annotations

import os
from dataclasses import replace

import pytest
from detect_builders import Sink, engine_with
from storage_helpers import KINDS, make_repo

from netsentinel.analysis import summarize
from netsentinel.analysis.ja4 import ja4
from netsentinel.analysis.tls import parse_client_hello
from netsentinel.core.errors import ConfigError
from netsentinel.core.models import Confidence, SeenRow, Severity, TlsEvent, TlsRow
from netsentinel.detect import DetectConfig, DetectionEngine, HistoryConfig, Ja4Config, TlsConfig
from netsentinel.detect.history import HostHistory
from netsentinel.detect.ja4 import Ja4Detector, load_ja4_list
from netsentinel.detect.netset import PRIVATE_NETWORKS, parse_set
from netsentinel.detect.tls_history import MAX_JA4, TlsStore
from netsentinel.loadtest.frames import ip4
from netsentinel.response.config import ResponseConfig
from netsentinel.response.decide import decide
from tests.unit.tls_builders import GREASE, client_hello, tcp

NS = 1_000_000_000
H = 3600
T0 = 1_700_000_000
HOST = ip4(0x0A000005)  # 10.0.0.5
HOST2 = ip4(0x0A000006)
PUB = ip4(0x08080808)  # 8.8.8.8
LEARN_S = 48 * H


def ja4_of(**kw) -> str:
    return ja4(parse_client_hello(client_hello(**kw)))


def hello_at(t_s: float, *, src: bytes = HOST, dst: bytes = PUB, sport: int = 40000, **kw):
    return tcp(client_hello(**kw), ts=int(t_s * NS), src=src, dst=dst, sport=sport)


def feed(eng: DetectionEngine, *frames) -> None:
    eng.on_packets(list(frames), [summarize(f) for f in frames])


def ciphers(n: int) -> tuple[int, ...]:
    """n 通りの違う JA4 を作る暗号スイートの並び(個数が違えば、JA4 の a 部が変わる)。"""
    return tuple(0xC000 + i for i in range(n + 2))


def make(cfg: Ja4Config | None = None, **kw) -> tuple[DetectionEngine, Sink, Ja4Detector]:
    cfg = cfg or Ja4Config()
    eng, sink = engine_with(lambda emit, ctx: Ja4Detector(cfg, emit, ctx), DetectConfig(ja4=cfg), history=True, tls=True, **kw)
    return eng, sink, eng._dets[0]  # noqa: SLF001


def learn(eng: DetectionEngine, t0: float = T0, **kw) -> float:
    """ホスト 10.0.0.5 の通常の TLS を 1 つ見せて、学習の起点を作り、学習が終わる時刻を返す。"""
    feed(eng, hello_at(t0, **kw))
    return t0 + LEARN_S + 1


# ---------------------------------------------------------------- TlsStore
def test_store_note_reports_new_host_ja4_pair_only() -> None:
    s = TlsStore(100, 100)
    assert s.note("h1", "J", "a.test", "1.1.1.1", 10 * NS) is True
    assert s.note("h1", "J", "b.test", "2.2.2.2", 20 * NS) is False  # 同じ (ホスト, JA4): SNI・宛先が違うだけ
    assert s.note("h2", "J", "a.test", "1.1.1.1", 30 * NS) is True  # 別のホストにとっては初めて
    rows = {(r.host, r.sni, r.dst): r for r in s.rows()}
    assert rows[("h1", "a.test", "1.1.1.1")].count == 1 and len(s) == 3
    s.note("h1", "J", "a.test", "1.1.1.1", 50 * NS)
    r = {(x.host, x.sni, x.dst): x for x in s.rows("h1")}[("h1", "a.test", "1.1.1.1")]
    assert (r.first_ns, r.last_ns, r.count) == (10 * NS, 50 * NS, 2)
    assert s.host_ja4s("h1") == {"J"} and s.hosts_using("J") == 2


def test_store_per_host_cap_forgets_the_oldest_of_that_host_only() -> None:
    s = TlsStore(1000, 3)
    for i in range(5):
        s.note("h", "J", f"n{i}.test", "1.1.1.1", i * NS)
    s.note("other", "J", "x.test", "1.1.1.1", 9 * NS)
    assert sorted(r.sni for r in s.rows("h")) == ["n2.test", "n3.test", "n4.test"] and s.evicted == 2 and len(s.rows("other")) == 1


def test_store_global_cap_forgets_the_stalest_host_and_never_exceeds_it() -> None:
    s = TlsStore(10, 100)
    for i in range(200):
        s.note(f"10.0.{i % 7}.1", f"J{i % 5}", f"n{i}.test", "1.1.1.1", i * NS)
    assert len(s) <= 10 and len(s.rows()) == len(s) and s.pending() <= 10


def test_store_dirty_roundtrip_keeps_counts_and_refreshes_only_after_an_hour() -> None:
    s = TlsStore(100, 100)
    s.note("h", "J", "a.test", "1.1.1.1", 100 * NS)
    first = s.take_dirty()
    assert len(first) == 1 and first[0] == TlsRow("h", "J", "a.test", "1.1.1.1", 100 * NS, 100 * NS, 1) and s.take_dirty() == []
    s.note("h", "J", "a.test", "1.1.1.1", 200 * NS)  # 1 時間たっていない → 書き直さない
    assert s.take_dirty() == []
    s.note("h", "J", "a.test", "1.1.1.1", (100 + H) * NS)
    again = s.take_dirty()
    assert len(again) == 1 and again[0].count == 3 and again[0].first_ns == 100 * NS

    t = TlsStore(100, 100)
    assert t.load(sorted(first + again, key=lambda r: -r.last_ns)) == 1  # 同じキーは 1 件
    assert t.take_dirty() == [] and t.rows("h")[0].count == 1  # 保存済みとして読む(すぐには書き戻さない)


def test_store_load_respects_limits_and_keeps_the_newest() -> None:
    rows = [TlsRow("h", "J", f"n{i}.test", "1.1.1.1", i * NS, i * NS, 1) for i in range(10, 0, -1)]  # 新しい順
    s = TlsStore(100, 4)
    s.load(rows)
    assert sorted(int(r.sni[1:-5]) for r in s.rows()) == [7, 8, 9, 10]


def test_store_count_saturates_instead_of_overflowing() -> None:
    s = TlsStore(10, 10)
    s.load([TlsRow("h", "J", "", "1.1.1.1", NS, NS, 2**40)])
    s.note("h", "J", "", "1.1.1.1", 2 * NS)
    assert s.rows()[0].count == 0xFFFFFFFF


def test_store_rarity_is_unknown_when_the_ja4_table_is_full() -> None:
    s = TlsStore(10**6, 10**6)
    assert s.hosts_using("never") == 0  # 一度も見ていない
    for i in range(MAX_JA4):
        s.note("h", f"J{i}", "", "1.1.1.1", NS)
    assert s.hosts_using("J0") == 1 and s.hosts_using("never") == 0
    s.note("h", "overflow", "", "1.1.1.1", NS)
    assert s.hosts_using("overflow") is None and s.hosts_using("never") is None  # 数えられない = 珍しいとは言わない
    assert s.ja4_count() == MAX_JA4


def test_store_ja4_host_set_is_bounded() -> None:
    s = TlsStore(10**5, 10)
    for i in range(500):
        s.note(f"10.0.{i // 250}.{i % 250}", "J", "", "1.1.1.1", NS)
    assert s.hosts_using("J") == 64


# ---------------------------------------------------------------- HostHistory
def hist(learning_hours: float = 48.0, **hk) -> HostHistory:
    return HostHistory(HistoryConfig(learning_hours=learning_hours, **hk), None, parse_set(PRIVATE_NETWORKS), TlsConfig())


def event(ja4: str, t_s: float, *, src: bytes = HOST, dst: bytes = PUB, status: int = 0, sni: str = "a.test"):
    hello = parse_client_hello(client_hello(sni=sni))
    return TlsEvent(int(t_s * NS), src, dst, 40000, 443, status, hello if status == 0 else None, 1, ja4 if status == 0 else "")


def test_ja4_novelty_states() -> None:
    h = hist()
    assert h.ja4_novelty("10.0.0.5", "A", T0 * NS) == "learning"  # このホストの TLS を、まだ見ていない
    h.on_tls([event("A", T0)])
    assert h.ja4_novelty("10.0.0.5", "B", (T0 + 10) * NS) == "learning"  # 見始めて間もない
    assert h.ja4_novelty("10.0.0.5", "A", (T0 + LEARN_S + 1) * NS) == "known_ja4"
    assert h.ja4_novelty("10.0.0.5", "B", (T0 + LEARN_S + 1) * NS) == "new_ja4"
    assert h.ja4_novelty("10.0.0.9", "B", (T0 + LEARN_S + 1) * NS) == "learning"  # 別のホストは、自分の学習


def test_ja4_novelty_is_unknown_when_the_hosts_records_are_full() -> None:
    h = hist(max_per_host=3)  # host / tls / ja4 の 3 件で、このホストは満杯
    h.on_tls([event("A", T0)])
    assert h.seen.saturated("10.0.0.5")
    assert h.ja4_novelty("10.0.0.5", "B", (T0 + LEARN_S + 1) * NS) == "unknown"


def test_on_tls_records_only_outbound_readable_hellos() -> None:
    h = hist()
    h.on_tls([event("A", T0, status=1), event("B", T0, src=PUB, dst=HOST), event("C", T0, dst=HOST2), event("D", T0, dst=ip4(0xE0000001)),
              event("E", T0, src=ip4(0x08080404), dst=PUB)])
    assert len(h.tls) == 0 and h.seen.get("10.0.0.5", "ja4", "A") is None
    h.on_tls([event("F", T0, sni="Mixed.Example")])
    assert [r.sni for r in h.tls.rows()] == ["mixed.example"]  # SNI は小文字で覚える


# ---------------------------------------------------------------- 検知器: ja4_new
def test_new_ja4_is_silent_while_learning_then_reported_once() -> None:
    eng, sink, _ = make(Ja4Config(diverse=False, legacy=False))
    feed(eng, hello_at(T0))  # 学習の起点
    feed(eng, hello_at(T0 + 60, ciphers=ciphers(3)))  # 学習中の「初めて」は、記録するだけ
    assert sink.alerts == []
    late = T0 + LEARN_S + 5
    feed(eng, hello_at(late, ciphers=ciphers(3)))  # 学習中に見た JA4 は、もう知っている
    assert sink.alerts == []
    feed(eng, hello_at(late + 1, ciphers=ciphers(5), sni="new.example"))
    assert sink.kinds() == ["ja4_new"]
    a = sink.alerts[0]
    assert a.detector == "ja4" and a.src == "10.0.0.5" and a.dst == "8.8.8.8" and a.severity == Severity.LOW
    assert a.subject == ja4_of(ciphers=ciphers(5)) and a.details["sni"] == "new.example" and a.details["other_hosts"] == 0
    assert a.details["observed"] == 1 and a.details["ech"] is False
    feed(eng, hello_at(late + 2, ciphers=ciphers(5)))  # 2 回目は、もう知っている
    assert sink.kinds() == ["ja4_new"]


def test_new_ja4_confidence_depends_on_whether_other_hosts_use_it() -> None:
    eng, sink, _ = make(Ja4Config(diverse=False, legacy=False), )
    feed(eng, hello_at(T0), hello_at(T0, src=HOST2, sport=40001))
    late = T0 + LEARN_S + 5
    feed(eng, hello_at(late, src=HOST2, sport=40002, ciphers=ciphers(4)))  # HOST2 が先に使う(HOST2 自身にとっても初めて)
    feed(eng, hello_at(late + 1, ciphers=ciphers(4), sport=40003))  # HOST も初めて。ただし HOST2 は使っている
    by_src = {a.src: a for a in sink.alerts}
    assert by_src["10.0.0.6"].details["other_hosts"] == 0 and by_src["10.0.0.6"].confidence >= Confidence.MEDIUM
    assert by_src["10.0.0.5"].details["other_hosts"] == 1
    # 他のホストが使っている JA4 は、確信度を 1 段上げる材料(初めての相手)があっても、最初から LOW 始まり
    assert by_src["10.0.0.5"].confidence <= Confidence.MEDIUM


def test_new_ja4_disabled_and_without_history_is_silent() -> None:
    eng, sink, _ = make(Ja4Config(new=False, diverse=False, legacy=False))
    late = learn(eng)
    feed(eng, hello_at(late, ciphers=ciphers(3)))
    assert sink.alerts == []
    cfg = Ja4Config(diverse=False, legacy=False)
    eng2, sink2 = engine_with(lambda emit, ctx: Ja4Detector(cfg, emit, ctx), DetectConfig(ja4=cfg), history=False, tls=True)
    feed(eng2, hello_at(T0), hello_at(T0 + LEARN_S + 5, ciphers=ciphers(3)))
    assert sink2.alerts == []


def test_unreadable_inbound_and_internal_hellos_are_ignored() -> None:
    eng, sink, _ = make(Ja4Config(diverse=False))
    late = learn(eng)
    feed(eng, hello_at(late, src=PUB, dst=HOST, ciphers=ciphers(3)))  # 外 → 内
    feed(eng, hello_at(late, dst=HOST2, ciphers=ciphers(4)))  # 内 → 内
    feed(eng, hello_at(late, dst=ip4(0xFFFFFFFF), ciphers=ciphers(5)))  # ブロードキャスト
    bad = bytearray(client_hello())
    bad[9] = 0xFF  # 壊した ClientHello(読めない: イベントは status != OK)
    feed(eng, tcp(bytes(bad), ts=int(late * NS), src=HOST, dst=PUB))
    assert sink.alerts == []


# ---------------------------------------------------------------- 検知器: ja4_diverse
def test_diverse_fires_once_at_the_threshold_within_the_window() -> None:
    cfg = Ja4Config(new=False, legacy=False, max_distinct=5, window_s=600.0)
    eng, sink, _ = make(cfg)
    for i in range(4):
        feed(eng, hello_at(T0 + i, ciphers=ciphers(i + 1)))
    assert sink.alerts == []
    feed(eng, hello_at(T0 + 10, ciphers=ciphers(5)))
    assert sink.kinds() == ["ja4_diverse"]
    a = sink.alerts[0]
    assert a.details["observed"] == 5 and a.details["threshold"] == 5 and a.details["unit"] == "種類" and len(a.details["sample"]) == 5
    assert a.severity == Severity.LOW and a.confidence == Confidence.LOW and a.dst == ""
    feed(eng, hello_at(T0 + 11, ciphers=ciphers(6)))  # 同じ窓では、もう出さない
    assert sink.kinds() == ["ja4_diverse"]


def test_diverse_does_not_count_repeats_and_resets_each_window() -> None:
    cfg = Ja4Config(new=False, legacy=False, max_distinct=3, window_s=600.0)
    eng, sink, _ = make(cfg)
    for i in range(30):
        feed(eng, hello_at(T0 + i, ciphers=ciphers(1 + i % 2)))  # 2 種類だけを繰り返す
    assert sink.alerts == []
    feed(eng, hello_at(T0 + 100, ciphers=ciphers(3)))  # 窓の中の 3 種類目
    assert sink.kinds() == ["ja4_diverse"]
    for i in range(2):  # 次の窓: 2 種類だけ → 出ない
        feed(eng, hello_at(T0 + 700 + i, ciphers=ciphers(1 + i)))
    assert sink.kinds() == ["ja4_diverse"]


def test_diverse_window_table_is_bounded() -> None:
    cfg = Ja4Config(new=False, legacy=False, max_distinct=3)
    eng, _, det = make(cfg)
    for i in range(1500):
        feed(eng, hello_at(T0, src=ip4(0x0A010000 + i), sport=40000 + i % 1000))
    assert len(det._win) <= 1024  # noqa: SLF001


# ---------------------------------------------------------------- 検知器: legacy_tls
def test_legacy_tls_reports_only_clients_that_offer_nothing_newer() -> None:
    eng, sink, _ = make(Ja4Config(new=False, diverse=False))
    old = dict(versions=(), sni="old.example")
    raw_old = client_hello(**old)
    assert raw_old[9:11] == b"\x03\x03"  # 既定の legacy_version は 1.2 → 版の拡張が無ければ 1.2 までは出せる扱い
    feed(eng, hello_at(T0, **old))
    assert sink.alerts == []
    feed(eng, hello_at(T0 + 1, versions=(0x0302, 0x0301)))  # 1.1 までしか提示しない
    assert sink.kinds() == ["legacy_tls"]
    a = sink.alerts[0]
    assert a.details["version"] == "TLS 1.1" and a.subject == "TLS 1.1" and a.severity == Severity.LOW
    feed(eng, hello_at(T0 + 2, versions=(0x0302, 0x0301), dst=ip4(0x01010101)))  # 宛先が違っても 1 件にまとめる
    assert sink.kinds() == ["legacy_tls"]


def test_legacy_tls_ignores_grease_and_newer_versions() -> None:
    eng, sink, _ = make(Ja4Config(new=False, diverse=False))
    feed(eng, hello_at(T0, versions=(GREASE, 0x0304, 0x0303, 0x0302)))
    feed(eng, hello_at(T0 + 1, versions=(GREASE, 0x0301)))
    assert sink.kinds() == ["legacy_tls"] and sink.alerts[0].details["version"] == "TLS 1.0"


# ---------------------------------------------------------------- 検知器: ja4_known(一覧ファイル)
GOOD = "t13d1516h2_8daaf6152771_e5627efa2ab1"


def write_list(tmp_path, text: str, mode: int = 0o644):
    p = tmp_path / "ja4.txt"
    p.write_text(text)
    os.chmod(p, mode)
    return p


def test_list_file_reads_comments_blank_lines_and_notes(tmp_path) -> None:
    p = write_list(tmp_path, f"# 自分の一覧\n\n{GOOD} # chrome\nnot-a-ja4\n  t12d0000h2_aaaaaaaaaaaa_bbbbbbbbbbbb ,メモ\n")
    got, skipped = load_ja4_list(str(p))
    assert got == {GOOD, "t12d0000h2_aaaaaaaaaaaa_bbbbbbbbbbbb"} and skipped == 1


def test_list_file_refuses_unsafe_or_unreadable_files(tmp_path) -> None:
    with pytest.raises(ConfigError, match="開けません"):
        load_ja4_list(str(tmp_path / "missing"))
    with pytest.raises(ConfigError, match="書き換え"):
        load_ja4_list(str(write_list(tmp_path, GOOD, 0o666)))
    with pytest.raises(ConfigError, match="通常のファイル"):
        load_ja4_list(str(tmp_path))
    link = tmp_path / "link.txt"
    link.symlink_to(write_list(tmp_path, GOOD))
    with pytest.raises(ConfigError):
        load_ja4_list(str(link))  # シンボリックリンクは追わない
    with pytest.raises(ConfigError, match="読める行がありません"):
        load_ja4_list(str(write_list(tmp_path, "hello\nworld\n")))
    with pytest.raises(ConfigError, match="大きすぎます"):
        load_ja4_list(str(write_list(tmp_path, (GOOD + "\n") * 40_000)))


def test_known_ja4_from_a_user_list_is_reported_even_while_learning(tmp_path) -> None:
    listed = ja4_of(ciphers=ciphers(6))
    p = write_list(tmp_path, f"{listed}  # 調べたい指紋\n")
    cfg = Ja4Config(new=False, diverse=False, legacy=False, watch_files=(str(p),))
    eng, sink, det = make(cfg)
    assert det.watch == {listed} and det.tracked() >= 1
    feed(eng, hello_at(T0, ciphers=ciphers(2)))
    assert sink.alerts == []
    feed(eng, hello_at(T0 + 1, ciphers=ciphers(6), sni="x.example"))
    assert sink.kinds() == ["ja4_known"]
    a = sink.alerts[0]
    assert a.subject == listed and a.severity == Severity.MEDIUM and a.details["sni"] == "x.example" and "一覧" in a.message


# ---------------------------------------------------------------- 自動対応に繋がらない・既定の文言
def test_ja4_alerts_never_become_response_proposals() -> None:
    eng, sink, _ = make(Ja4Config(max_distinct=2, window_s=600.0))
    feed(eng, hello_at(T0, versions=(0x0301,), ciphers=ciphers(1)), hello_at(T0 + 1, versions=(0x0301,), ciphers=ciphers(2)))
    assert {"legacy_tls", "ja4_diverse"} <= set(sink.kinds())
    from netsentinel.response.config import RuleConfig

    cfg = ResponseConfig(mode="auto", ttl_s=600, bad_ip=RuleConfig(True, 1, 0))
    for a in sink.alerts:
        assert decide(replace(a, severity=Severity.HIGH), cfg, frozenset()).skip == "no_rule" and a.severity <= Severity.MEDIUM


def test_messages_never_call_a_ja4_malicious() -> None:
    eng, sink, _ = make(Ja4Config(max_distinct=2, window_s=600.0))
    late = learn(eng)
    feed(eng, hello_at(late, versions=(0x0301,), ciphers=ciphers(1)), hello_at(late + 1, versions=(0x0301,), ciphers=ciphers(2)))
    assert sink.alerts and all("悪性" not in a.message and "マルウェア" not in a.message for a in sink.alerts)


def test_an_attacker_cannot_flood_alerts_by_cycling_ja4s() -> None:
    eng, sink, det = make(Ja4Config(legacy=False))
    late = learn(eng)
    for i in range(300):
        feed(eng, hello_at(late + i, ciphers=ciphers(1 + i % 90), sni=f"s{i}.example"))
    assert len([a for a in sink.alerts if a.kind == "ja4_diverse"]) == 1  # 窓ごとに 1 件
    assert len([a for a in sink.alerts if a.kind == "ja4_new"]) == 5  # 1 ホストにつき 1 時間に 5 件まで
    assert det.capped > 50


# ---------------------------------------------------------------- 設定
def test_config_validation() -> None:
    with pytest.raises(ValueError, match="max_distinct"):
        Ja4Config(max_distinct=1)
    with pytest.raises(ValueError, match="window_s"):
        Ja4Config(window_s=0)
    with pytest.raises(ValueError, match="watch_files"):
        Ja4Config(watch_files=("",))
    with pytest.raises(ValueError, match="max_entries"):
        TlsConfig(max_entries=0)
    with pytest.raises(ValueError, match="TLS の抽出"):
        DetectConfig(tls=TlsConfig(enabled=False))  # ja4 は既定で有効
    DetectConfig(tls=TlsConfig(enabled=False), ja4=Ja4Config(enabled=False))


def test_default_engine_reads_ja4_into_history_and_stats() -> None:
    eng = DetectionEngine(DetectConfig())
    feed(eng, hello_at(T0, sni="a.test"))
    st = eng.stats().history
    assert st["tls_entries"] == 1 and st["ja4_kinds"] == 1 and st["tls_pending"] == 1
    rows = eng.take_tls()
    assert len(rows) == 1 and rows[0].host == "10.0.0.5" and rows[0].sni == "a.test" and rows[0].dst == "8.8.8.8" and eng.take_tls() == []


# ---------------------------------------------------------------- 永続化(再起動をまたぐ)
@pytest.mark.parametrize("kind", [k for k in KINDS if k != "postgres"])
def test_restart_keeps_known_ja4s_through_the_database(kind, tmp_path) -> None:
    repo = make_repo(kind, tmp_path)
    repo.migrate()
    cfg = DetectConfig(ja4=Ja4Config(diverse=False, legacy=False))
    eng1 = DetectionEngine(cfg)
    feed(eng1, hello_at(T0), hello_at(T0 + 10, ciphers=ciphers(3)))
    seen, hours = eng1.take_history(100)
    repo.upsert_seen(seen)
    repo.upsert_tls(eng1.take_tls())
    assert repo.counts().tls == 2

    eng2 = DetectionEngine(cfg, on_alert=[sink := Sink()])  # 再起動
    eng2.history.load(repo.query_seen(1000), repo.query_host_hours(0))
    assert eng2.history.load_tls(repo.query_tls(1000)) == 2
    late = T0 + LEARN_S + 5
    feed(eng2, hello_at(late, ciphers=ciphers(3)))  # 再起動の前に使っていた JA4 → 初めてではない
    assert sink.alerts == []
    feed(eng2, hello_at(late + 1, ciphers=ciphers(7)))
    assert sink.kinds() == ["ja4_new"]
    repo.close()


def test_upgrade_from_a_database_without_tls_records_does_not_flood_new_ja4(tmp_path) -> None:
    """v5 の DB(「初めて」の記録はあるが、TLS の記録は無い)から更新した直後に、全ての JA4 が「初めて」にならない。"""
    cfg = DetectConfig(ja4=Ja4Config(diverse=False, legacy=False))
    eng = DetectionEngine(cfg, on_alert=[sink := Sink()])
    eng.history.load([SeenRow("10.0.0.5", "host", "", (T0 - 90 * 86400) * NS, T0 * NS)], [])
    feed(eng, hello_at(T0, ciphers=ciphers(9)))
    assert sink.alerts == []  # host の学習は終わっているが、TLS の学習はこれから(learning_hours)
    feed(eng, hello_at(T0 + LEARN_S + 5, ciphers=ciphers(10)))
    assert sink.kinds() == ["ja4_new"]


# ---------------------------------------------------------------- Repository の契約(メモリ / SQLite の同じ契約)
@pytest.fixture(params=["memory", "sqlite"])
def repo(request, tmp_path):
    r = make_repo(request.param, tmp_path)
    r.migrate()
    yield r
    r.close()


def test_upsert_tls_keeps_earliest_first_latest_last_and_largest_count(repo) -> None:
    repo.upsert_tls([TlsRow("h", "J", "a", "1.1.1.1", 100, 200, 3), TlsRow("h", "J", "b", "1.1.1.1", 5, 6, 1)])
    repo.upsert_tls([TlsRow("h", "J", "a", "1.1.1.1", 50, 150, 2), TlsRow("h", "J", "a", "1.1.1.1", 120, 900, 7)])
    rows = {r.sni: r for r in repo.query_tls(10)}
    assert rows["a"] == TlsRow("h", "J", "a", "1.1.1.1", 50, 900, 7) and rows["b"].count == 1
    assert repo.upsert_tls([]) == 0 and repo.counts().tls == 2


def test_query_tls_orders_newest_first_filters_and_limits(repo) -> None:
    repo.upsert_tls([TlsRow("h1", "J1", "a", "1.1.1.1", 1, 10, 1), TlsRow("h1", "J2", "b", "1.1.1.1", 1, 30, 1),
                     TlsRow("h2", "J1", "a", "2.2.2.2", 1, 20, 1)])
    assert [r.last_ns for r in repo.query_tls(10)] == [30, 20, 10]
    assert [r.host for r in repo.query_tls(10, ja4="J1")] == ["h2", "h1"]
    assert [r.ja4 for r in repo.query_tls(10, host="h1")] == ["J2", "J1"] and [r.sni for r in repo.query_tls(10, sni="b")] == ["b"]
    assert len(repo.query_tls(2)) == 2 and repo.query_tls(0) == [] and repo.query_tls(10, host="nobody") == []
    assert [r.dst for r in repo.query_tls(10, host="h1", ja4="J1", sni="a")] == ["1.1.1.1"]


def test_query_tls_treats_filter_values_as_data_not_sql(repo) -> None:
    repo.upsert_tls([TlsRow("h", "J", "a", "1.1.1.1", 1, 2, 1)])
    assert repo.query_tls(10, host="x' OR '1'='1") == [] and repo.query_tls(10, sni="%") == []


def test_purge_history_also_removes_old_tls_rows(repo) -> None:
    day = 86_400 * NS
    repo.upsert_tls([TlsRow("h", "J", "old", "1.1.1.1", 0, 100 * day, 1), TlsRow("h", "J", "new", "1.1.1.1", 0, 190 * day, 1)])
    assert repo.purge_batch("history", 110 * day, 100) == 1
    assert [r.sni for r in repo.query_tls(10)] == ["new"] and repo.purge_batch("history", 110 * day, 100) == 0
    repo.upsert_tls([TlsRow("h", "J", str(i), "1.1.1.1", 0, i, 1) for i in range(5)])
    assert repo.purge_batch("history", 10**9, 3) == 3  # 1 回の削除の件数の上限は、TLS の記録にも効く


def test_writer_persists_tls_rows_through_the_history_queue(repo) -> None:
    from netsentinel.storage.writer import HISTORY_QUEUE_MAX, StorageWriter

    w = StorageWriter(repo, repo.start_run(1), start=False)
    w.add_tls(TlsRow("h", "J", "a", "1.1.1.1", 1, 2, 1))
    assert w.pump(force=True) == 1 and w.stats().written_history == 1 and repo.counts().tls == 1
    for i in range(HISTORY_QUEUE_MAX + 5):
        w.add_tls(TlsRow("h", "J", str(i), "1.1.1.1", 1, 2, 1))
    assert w.stats().dropped_history == 5 and w.stats().lost >= 5
    w.close()


def test_new_ja4_budget_resets_after_an_hour() -> None:
    eng, sink, det = make(Ja4Config(diverse=False, legacy=False))
    late = learn(eng)
    for i in range(8):
        feed(eng, hello_at(late + i, ciphers=ciphers(1 + i)))
    assert len(sink.alerts) == 5 and det.capped == 3
    feed(eng, hello_at(late + H + 10, ciphers=ciphers(40)))
    assert len(sink.alerts) == 6


def test_monitor_loads_tls_rows_and_a_real_pipeline_records_them() -> None:
    """Monitor(サービスと同じ配線)に、前の起動の記録を渡して、実際のフレームを流す。"""
    from netsentinel.pipeline import Pipeline
    from netsentinel.service.monitor import Monitor
    from test_detect_integration import GeneratedSource

    cfg = DetectConfig(history=HistoryConfig(learning_hours=1.0), ja4=Ja4Config(diverse=False, legacy=False))
    alerts: list = []
    prior = [TlsRow("10.0.0.5", ja4_of(ciphers=ciphers(2)), "a.test", "8.8.8.8", (T0 - 99 * H) * NS, (T0 - 98 * H) * NS, 9)]
    seen = [SeenRow("10.0.0.5", "tls", "", (T0 - 99 * H) * NS, (T0 - 98 * H) * NS), SeenRow("10.0.0.5", "ja4", ja4_of(ciphers=ciphers(2)), (T0 - 99 * H) * NS, (T0 - 98 * H) * NS)]
    m = Monitor("synthetic", wall_clock=False, detect_config=cfg, on_alert=[alerts.append], history_rows=(seen, []), tls_rows=prior)
    frames = [hello_at(T0, ciphers=ciphers(2), sni="a.test"), hello_at(T0 + 5, ciphers=ciphers(6), sport=40001)]
    Pipeline(GeneratedSource(iter(frames)), [m.make_sink()], overflow="block").run()
    m.finish()
    assert [a.kind for a in alerts] == ["ja4_new"] and m.detect.stats().errors == 0
    rows = {(r.ja4, r.sni): r for r in m.detect.take_tls()}
    old = rows[(ja4_of(ciphers=ciphers(2)), "a.test")]
    assert old.count == 10 and old.first_ns == (T0 - 99 * H) * NS  # 前の記録に積み上がる
    assert len(rows) == 2
