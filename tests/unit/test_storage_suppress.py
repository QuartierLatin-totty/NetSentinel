"""誤検知の抑止の保存(Repository 契約)と、アラート検索(kind / text)。メモリ / SQLite / PostgreSQL(あるときだけ)で同じ結果になること。"""

from __future__ import annotations

import pytest
from storage_helpers import KINDS, NS, T0, make_repo

from netsentinel.core.models import MAX_SUPPRESSIONS, Alert, Severity, Suppression


@pytest.fixture(params=KINDS)
def repo(request, tmp_path):
    r = make_repo(request.param, tmp_path)
    r.migrate()
    yield r
    r.close()


def sup(i: int = 0, *, ttl: int = 100, **kw) -> Suppression:
    base = {"detector": "beacon", "src": "10.0.0.5"}
    base.update(kw)
    return Suppression(0, T0 + i * NS, T0 + (i + ttl) * NS, **base)


def test_add_query_roundtrip_and_order(repo) -> None:
    a = repo.add_suppression(sup(0, reason="NTP 監視", actor="cli:me", dst="10.0.0.1"))
    b = repo.add_suppression(sup(1, detector="dns_domain", src="", subject="例え.example.com"))
    assert b > a
    got = repo.query_suppressions(T0 + 10 * NS)
    assert [s.id for s in got] == [b, a]  # 新しい(id が大きい)順
    first = got[1]
    assert (first.detector, first.src, first.dst, first.reason, first.actor) == ("beacon", "10.0.0.5", "10.0.0.1", "NTP 監視", "cli:me")
    assert got[0].subject == "例え.example.com" and got[0].src == ""


def test_expiry_end_and_history(repo) -> None:
    i = repo.add_suppression(sup(0, ttl=100))
    assert repo.query_suppressions(T0 + 99 * NS) and not repo.query_suppressions(T0 + 100 * NS)  # 期限の時刻には、もう無効
    assert repo.end_suppression(i, T0 + 50 * NS) is True
    assert repo.query_suppressions(T0 + 60 * NS) == []
    assert repo.end_suppression(i, T0 + 60 * NS) is False  # 終わらせたものは、もう一度は終わらせられない
    assert repo.end_suppression(999, T0) is False
    [old] = repo.query_suppressions(T0 + 60 * NS, active_only=False)
    assert old.expires_ns == T0 + 50 * NS  # 記録は残る


def test_active_limit_and_purge(repo) -> None:
    for k in range(MAX_SUPPRESSIONS):
        repo.add_suppression(sup(0, ttl=100, subject=f"s{k}"))
    with pytest.raises(ValueError, match="最大"):
        repo.add_suppression(sup(0, subject="over"))
    assert repo.add_suppression(sup(200, ttl=10, subject="later"))  # 期限が切れたあとなら、また入る
    assert repo.purge_batch("response", T0 + 150 * NS, 10_000) == MAX_SUPPRESSIONS
    assert len(repo.query_suppressions(T0 + 205 * NS, active_only=False)) == 1


def test_rule_needs_narrowing_and_valid_fields() -> None:
    with pytest.raises(ValueError, match="絞って"):
        Suppression(0, 1, 2, "beacon")
    with pytest.raises(ValueError, match="IP アドレス"):
        Suppression(0, 1, 2, "beacon", src="10.0.0.0.1")
    with pytest.raises(ValueError, match="IP アドレス"):
        Suppression(0, 1, 2, "beacon", src="::0001")  # 正規の形ではない
    with pytest.raises(ValueError, match="期限"):
        Suppression(0, 10, 10, "beacon", src="10.0.0.5")
    with pytest.raises(ValueError, match="最長"):
        Suppression(0, 0, 400 * 86_400 * NS, "beacon", src="10.0.0.5")


def test_matching_is_exact_and_ignores_unset_fields() -> None:
    a = Alert(T0, "beacon", "tcp", Severity.MEDIUM, "10.0.0.5", "93.184.216.34", "m", subject="x")
    assert Suppression(1, 0, 9, "beacon", src="10.0.0.5").matches(a)
    assert Suppression(1, 0, 9, "beacon", src="10.0.0.5", dst="93.184.216.34", kind="tcp", subject="x").matches(a)
    assert not Suppression(1, 0, 9, "beacon", src="10.0.0.6").matches(a)
    assert not Suppression(1, 0, 9, "dns", src="10.0.0.5").matches(a)
    assert not Suppression(1, 0, 9, "beacon", kind="udp").matches(a)
    assert not Suppression(1, 0, 9, "beacon", subject="X").matches(a)  # 完全一致(大文字小文字も)


def mk(i: int, **kw) -> Alert:
    return Alert(T0 + i * NS, kw.pop("detector", "dns_domain"), kw.pop("kind", "dns_tunnel"), Severity.MEDIUM, "10.0.0.5", "10.0.0.1",
                 kw.pop("message", f"m{i}"), {}, **kw)


def test_alert_search_by_kind_and_text(repo) -> None:
    run = repo.start_run(T0, "eth0", {})
    repo.insert_alerts(run, [mk(1, message="Tunnel to EVIL.example.com"), mk(2, kind="dga_suspect", message="100% random_name"),
                             mk(3, message="x", subject="Odd-Subject"), mk(4, detector="beacon", kind="tcp", message="plain")])
    assert {a.message for a in repo.query_alerts(kind="dga_suspect")} == {"100% random_name"}
    assert {a.message for a in repo.query_alerts(text="evil.EXAMPLE")} == {"Tunnel to EVIL.example.com"}  # 大文字小文字を区別しない
    assert {a.message for a in repo.query_alerts(text="odd-sub")} == {"x"}  # subject も探す
    assert {a.message for a in repo.query_alerts(text="100%")} == {"100% random_name"}  # % はただの文字
    assert repo.query_alerts(text="%") != [] and len(repo.query_alerts(text="%")) == 1
    assert {a.message for a in repo.query_alerts(text="r_ndom")} == set()  # _ もただの文字(任意の 1 文字ではない)
    assert {a.message for a in repo.query_alerts(text="random_n")} == {"100% random_name"}
    assert [a.message for a in repo.query_alerts(detector="dns_domain", kind="dns_tunnel", text="e", limit=10)] == ["x", "Tunnel to EVIL.example.com"]
