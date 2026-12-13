"""responder の境界値の試験(変異テストで、境界を動かしても落ちなかった箇所を固定する)。"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from response_helpers import FACTS, GATEWAY, Clock, responder_handler
from test_responder_backend import FakeNft, good_table

from netsentinel.ipc.sockets import connect_seqpacket
from netsentinel.response import protocol as p
from netsentinel.responder import backend as backend_mod
from netsentinel.responder import server as server_mod
from netsentinel.responder.backend import BackendError, FakeBackend, NftBackend, subprocess_runner
from netsentinel.responder.server import MAX_CONNECTIONS, Handler, ResponderConfig, ResponderServer, _clip_args


def call(h: Handler, cmd: str, peer=(1, 0), **args):
    r = p.decode_response(h.handle(p.encode_request(1, cmd, args), peer))
    return r.ok, (r.result if r.ok else (r.error_code, r.error_message))


def block(h, addr="203.0.113.9", direction="in", ttl=60, **kw):
    return call(h, "block", dir=direction, addr=addr, ttl_s=ttl, reason="t", **kw)


# ---------------------------------------------------------------- 設定
def test_responder_config_edges_and_defaults() -> None:
    sock = Path("/tmp/x.sock")
    d = ResponderConfig(sock, frozenset({0}))
    assert (d.max_ttl_s, d.max_entries, d.max_new_per_min, d.facts_ttl_s) == (86400, 256, 10, 10.0)
    assert (MAX_CONNECTIONS, server_mod.IDLE_TIMEOUT_S, backend_mod.NFT_TIMEOUT_S) == (4, 60.0, 5.0)
    for kw in ({"max_ttl_s": 1}, {"max_ttl_s": 7 * 86400}, {"max_entries": 1}, {"max_entries": 4096}, {"max_new_per_min": 1}, {"max_new_per_min": 600}):
        ResponderConfig(sock, frozenset({0}), **kw)
    for kw in ({"max_ttl_s": 0}, {"max_ttl_s": 7 * 86400 + 1}, {"max_entries": 0}, {"max_entries": 4097}, {"max_new_per_min": 0}, {"max_new_per_min": 601}):
        with pytest.raises(ValueError):
            ResponderConfig(sock, frozenset({0}), **kw)
    with pytest.raises(ValueError):
        ResponderConfig(sock, frozenset())


# ---------------------------------------------------------------- Handler
def test_entry_limit_is_exact_and_refresh_is_allowed_at_the_limit() -> None:
    h, _ = responder_handler(max_entries=2, max_new=600)
    assert block(h, "203.0.113.1")[0] and block(h, "203.0.113.2")[0]  # 2 件目(上限ちょうど)までは入る
    assert block(h, "203.0.113.3")[1][0] == "limit"
    assert block(h, "203.0.113.2")[0]  # 同じものの入れ直しは、上限でも通る
    assert block(h, "203.0.113.2", "out")[1][0] == "limit"  # 向きが違えば別のもの


def test_rate_window_is_exactly_sixty_seconds() -> None:
    clk = Clock()
    h, _ = responder_handler(clk, max_new=1)
    assert block(h)[0]
    clk.advance(60 - 1e-6)
    assert block(h)[1][0] == "limit"  # 60 秒に足りない
    clk.advance(1e-6)
    assert block(h)[0]  # ちょうど 60 秒: 窓の外


def test_facts_are_reread_exactly_at_the_ttl() -> None:
    clk = Clock()
    n = {"calls": 0}

    def facts():
        n["calls"] += 1
        return FACTS

    h, _ = responder_handler(clk)
    h._facts_fn = facts  # noqa: SLF001
    block(h)
    assert n["calls"] == 1
    clk.advance(10 - 1e-6)
    block(h, "203.0.113.10")
    assert n["calls"] == 1
    clk.advance(1e-6)
    block(h, "203.0.113.11")
    assert n["calls"] == 2  # ちょうど 10 秒: 読み直す
    # 時計が 0 付近でも、最初は読む
    h2, _ = responder_handler(Clock(0))
    h2._facts_fn = facts  # noqa: SLF001
    n["calls"] = 0
    block(h2)
    assert n["calls"] == 1


def test_counters_are_exact() -> None:
    h, b = responder_handler()
    p_bad = h.handle(b"garbage")
    assert p.decode_response(p_bad).error_code == "bad_request" and h.counters["bad_request"] == 1
    assert block(h, GATEWAY)[1][0] == "refused" and h.counters["refused"] == 1
    b.fail = "x"
    assert block(h)[1][0] == "backend" and h.counters["backend"] == 1
    b.fail = ""
    b.list = lambda: (_ for _ in ()).throw(RuntimeError("x"))  # type: ignore[method-assign]
    assert call(h, "list")[1][0] == "internal" and h.counters["internal"] == 1
    b2 = FakeBackend()
    h2 = responder_handler(backend=b2)[0]
    assert block(h2)[0] and h2.counters["blocked"] == 1


def test_status_reports_exact_numbers() -> None:
    h, _ = responder_handler(max_entries=7, max_ttl=123)
    block(h, ttl=100)
    ok, st = call(h, "status")
    assert ok and (st["entries"], st["max_entries"], st["max_ttl_s"], st["ready"], st["backend"]) == (1, 7, 123, True, "FakeBackend")
    assert st["protected_count"] == len(FACTS.protected())


def test_audit_records_peer_or_none_and_args_are_clipped(caplog) -> None:
    h, _ = responder_handler()
    with caplog.at_level(logging.INFO, logger="netsentinel.responder.audit"):
        block(h, peer=(123, 1000))
        h.handle(p.encode_request(1, "block", {"dir": "in", "addr": GATEWAY, "ttl_s": 5}), None)
    recs = [json.loads(r.getMessage()) for r in caplog.records]
    ok_rec, refused_rec = recs[0], recs[1]
    assert (ok_rec["event"], ok_rec["peer_pid"], ok_rec["peer_uid"]) == ("block", 123, 1000)
    assert (refused_rec["event"], refused_rec["peer_pid"], refused_rec["peer_uid"]) == ("rejected", None, None)


def test_clip_args_limits() -> None:
    out = _clip_args({"k" * 50: "v" * 100, "n": 5, "f": 1.5, "b": True, "z": None, "o": [1], "d": {"a": 1}})
    assert list(out)[0] == "k" * 40 and out["k" * 40] == "v" * 80
    assert out["n"] == 5 and out["f"] == 1.5 and out["b"] is True and out["z"] is None and out["o"] == "…" and out["d"] == "…"
    many = _clip_args({f"k{i}": i for i in range(25)})
    assert len(many) == 10


def test_unblock_audit_and_flush_audit(caplog) -> None:
    h, _ = responder_handler()
    block(h)
    with caplog.at_level(logging.INFO, logger="netsentinel.responder.audit"):
        call(h, "unblock", dir="in", addr="203.0.113.9")
        call(h, "flush")
    recs = [json.loads(r.getMessage()) for r in caplog.records]
    assert [(r["event"], r.get("removed")) for r in recs] == [("unblock", True), ("flush", 0)]


# ---------------------------------------------------------------- 実ソケット
def test_connection_limit_is_four_and_a_fifth_is_closed(tmp_path) -> None:
    cfg = ResponderConfig(tmp_path / "r.sock", frozenset({os.geteuid()}), (), 3600, 64, 600)
    srv = ResponderServer(cfg, Handler(cfg, FakeBackend(), facts=lambda: FACTS))
    srv.start()
    try:
        held = [connect_seqpacket(cfg.socket_path, 3) for _ in range(4)]
        for c in held:
            c.send(p.encode_request(1, "ping"))
            assert p.decode_response(c.recv(1000)).ok
        fifth = connect_seqpacket(cfg.socket_path, 3)
        fifth.settimeout(3)
        try:
            fifth.send(p.encode_request(1, "ping"))
            assert fifth.recv(1000) == b""
        except OSError:
            pass
        assert srv.rejected_busy == 1
        for c in (*held, fifth):
            c.close()
    finally:
        srv.close()


def test_server_accepts_a_maximum_size_message_and_rejects_one_more_byte(tmp_path) -> None:
    cfg = ResponderConfig(tmp_path / "r.sock", frozenset({os.geteuid()}), (), 3600, 64, 600)
    srv = ResponderServer(cfg, Handler(cfg, FakeBackend(), facts=lambda: FACTS))
    srv.start()
    try:
        c = connect_seqpacket(cfg.socket_path, 3)
        pad = 65536 - len(p.encode_request(1, "ping", {"x": ""}))
        exact = p.encode_request(1, "ping", {"x": "a" * pad})
        c.send(exact)
        r = p.decode_response(c.recv(70000))
        assert not r.ok and r.error_code == "bad_request" and "未知" in (r.error_message or "") or "args" in (r.error_message or "")  # 大きさは通り、中身(未知のキー)で拒否される
        c.send(exact + b" ")  # 1 バイト超え
        r = p.decode_response(c.recv(70000))
        assert not r.ok and "大きすぎ" in (r.error_message or "")
        c.close()
    finally:
        srv.close()


# ---------------------------------------------------------------- FakeBackend
def test_fake_backend_expiry_is_exact_and_list_never_negative() -> None:
    t = {"v": 1000.0}
    b = FakeBackend(lambda: t["v"])
    assert b.ready_calls == 0
    b.ensure_ready()
    b.ensure_ready()
    assert b.ready_calls == 2
    b.add("in", "203.0.113.9", 10)
    t["v"] = 1009.999
    assert [e.expires_in_s for e in b.list()] == [0]  # 残り 0.001 秒 → 0(負にならない)
    t["v"] = 1010.0
    assert b.list() == []  # ちょうど期限: 消える
    assert b.add("in", "203.0.113.9", 1) is False and b.add("in", "203.0.113.9", 1) is True
    with pytest.raises(ValueError):
        b.add("in", "203.0.113.9", 0)
    assert b.add("in", "203.0.113.20", 1) is False  # ttl 1 は通る


def test_fake_backend_rejects_lookalike_addresses() -> None:
    b = FakeBackend()
    for addr in ("1.2.3.4/32", "fe80::1%lo", "", None):
        with pytest.raises(ValueError):
            b.add("in", addr, 5)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            b.remove("in", addr)  # type: ignore[arg-type]


# ---------------------------------------------------------------- NftBackend
def test_nft_error_message_is_clipped_to_300_chars() -> None:
    def run(args, stdin):
        return 1, "", "e" * 1000

    with pytest.raises(BackendError) as e:
        NftBackend(run)._nft(["x"])  # noqa: SLF001
    assert "終了コード 1" in str(e.value) and str(e.value).count("e") >= 300 and "e" * 301 not in str(e.value)


@pytest.mark.parametrize("drop", ["set", "chain", "rule"])
def test_table_check_requires_every_part(drop) -> None:
    for victim in range(1, 5):
        f = FakeNft()
        t = good_table()
        if drop == "set":
            items = [i for i in t["nftables"] if not (("set" in i) and i["set"]["name"] == f"block_{('in4', 'in6', 'out4', 'out6')[victim - 1]}")]
        elif drop == "chain":
            if victim > 2:
                continue
            items = [i for i in t["nftables"] if not (("chain" in i) and i["chain"]["name"] == ("input", "output")[victim - 1])]
        else:
            rules = [i for i in t["nftables"] if "rule" in i]
            items = [i for i in t["nftables"] if i is not rules[victim - 1]]
        f.table = {"nftables": items}
        NftBackend(f).ensure_ready()
        assert any(c[0][:2] == ["delete", "table"] for c in f.calls), (drop, victim)  # 欠けていれば、作り直す
    f = FakeNft()
    f.table = good_table()
    NftBackend(f).ensure_ready()
    assert not any(c[0][:2] == ["delete", "table"] for c in f.calls)  # 揃っていれば、触らない


def test_table_check_rule_must_be_a_drop_in_the_right_chain() -> None:
    f = FakeNft()
    t = good_table()
    for item in t["nftables"]:
        if "rule" in item and item["rule"]["chain"] == "input" and "block_in4" in json.dumps(item):
            item["rule"]["chain"] = "output"  # 逆のチェーンに付いている
    f.table = t
    NftBackend(f).ensure_ready()
    assert any(c[0][:2] == ["delete", "table"] for c in f.calls)
    f2 = FakeNft()
    t2 = good_table()
    for item in t2["nftables"]:
        if "rule" in item and "block_in4" in json.dumps(item):
            item["rule"]["expr"] = [{"match": {"right": "@block_in4"}}, {"accept": None}]  # drop ではない
    f2.table = t2
    NftBackend(f2).ensure_ready()
    assert any(c[0][:2] == ["delete", "table"] for c in f2.calls)


def test_table_check_tolerates_non_dict_documents() -> None:
    for doc in (None, [], "x", {"nftables": "x"}, {"nftables": [1, None, {"set": 3}, {"chain": 3}, {"rule": 3}]}):
        f = FakeNft()
        f.table = doc
        NftBackend(f).ensure_ready()
        assert any(c[1] and "add table" in c[1] for c in f.calls)  # 作り直して、新しく作る


def test_list_parsing_expires_and_non_dict_items() -> None:
    def run(args, stdin):
        name = args[-1]
        elems = {"block_in4": [{"elem": {"val": "203.0.113.9", "expires": 41}}, {"elem": {"val": "203.0.113.10"}}, {"elem": {"val": "203.0.113.11", "expires": -5}}, {"nokey": 1}]}.get(name, [])
        return 0, json.dumps({"nftables": ["junk", {"set": "junk"}, {"set": {"name": name, "elem": elems}}]}), ""

    got = [(e.addr, e.expires_in_s) for e in NftBackend(run).list()]
    assert got == [("203.0.113.10", 0), ("203.0.113.11", 0), ("203.0.113.9", 41)]  # 期限がなければ 0・負は 0
    assert NftBackend(lambda a, s: (0, json.dumps([1]), "")).list() == []  # 辞書でない文書は、空


def test_add_and_remove_command_lines_and_flush_count() -> None:
    f = FakeNft()
    b = NftBackend(f)
    assert b.add("out", "2001:db8::5", 90) is True  # delete が成功(rc 0)= 入れ直し
    delete, add = f.calls[0], f.calls[1]
    assert delete[0] == ["delete", "element", "inet", "netsentinel", "block_out6", "{ 2001:db8::5 }"]
    assert add[0] == ["-f", "-"] and add[1] == "add element inet netsentinel block_out6 { 2001:db8::5 timeout 90s }\n"
    f.rc["delete element inet"] = 1
    assert b.add("in", "203.0.113.9", 5) is False
    assert b.remove("in", "203.0.113.9") is False
    f.rc.clear()
    assert b.remove("in", "203.0.113.9") is True and f.calls[-1][0][-2] == "block_in4"


def test_flush_counts_entries_before_flushing_each_set() -> None:
    calls = []

    def run(args, stdin):
        calls.append(list(args))
        if args[:2] == ["-j", "list"]:
            name = args[-1]
            n = {"block_in4": 2, "block_out6": 1}.get(name, 0)
            return 0, json.dumps({"nftables": [{"set": {"name": name, "elem": [f"198.51.100.{i + 1}" if "4" in name else f"2001:db8::{i + 1}" for i in range(n)]}}]}), ""
        return 0, "{}", ""

    assert NftBackend(run).flush() == 3
    assert [c[-1] for c in calls if c[0] == "flush"] == ["block_in4", "block_in6", "block_out4", "block_out6"]


def test_runner_environment_and_timeout(tmp_path) -> None:
    fake = tmp_path / "nft"
    fake.write_text("#!/bin/sh\nenv\n")
    fake.chmod(0o755)
    rc, out, _ = subprocess_runner(str(fake))([], None)
    assert rc == 0 and "PATH=/usr/sbin:/usr/bin:/sbin:/bin" in out and "LANG=C" in out and "HOME" not in out
    slow = tmp_path / "slow"
    slow.write_text("#!/bin/sh\nsleep 30\n")
    slow.chmod(0o755)
    old = backend_mod.NFT_TIMEOUT_S
    backend_mod.NFT_TIMEOUT_S = 0.3
    try:
        t = time.monotonic()
        with pytest.raises(BackendError, match="0.3 秒以内"):
            subprocess_runner(str(slow))([], None)
        assert time.monotonic() - t < 5
    finally:
        backend_mod.NFT_TIMEOUT_S = old
    garbage = tmp_path / "garbage"
    garbage.write_bytes(b"\x7fELF-not-really")
    garbage.chmod(0o755)
    with pytest.raises(BackendError, match="起動できません|実行できません"):
        subprocess_runner(str(garbage))([], None)


def test_module_main_runs_with_fake_backend_help() -> None:
    r = subprocess.run([sys.executable, "-m", "netsentinel.responder", "--help"], capture_output=True, text=True, timeout=30, check=False,
                       env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src")})
    assert r.returncode == 0 and "--allow-uid" in r.stdout


def test_nft_backend_ttl_edge_and_runner_error_text(tmp_path) -> None:
    f = FakeNft()
    b = NftBackend(f)
    b.add("in", "203.0.113.9", 1)  # ttl 1 は通る
    with pytest.raises(ValueError):
        b.add("in", "203.0.113.9", 0)
    bad = tmp_path / "bad"
    bad.write_bytes(b"\x7fELF-not-really")
    bad.chmod(0o755)
    with pytest.raises(BackendError) as e:
        subprocess_runner(str(bad))([], None)
    assert "[Errno" not in str(e.value)  # OS の理由だけを出す(例外の全文は出さない)


def test_serve_forever_keeps_serving_until_shutdown(tmp_path) -> None:
    import threading

    cfg = ResponderConfig(tmp_path / "r.sock", frozenset({os.geteuid()}), (), 3600, 64, 600)
    srv = ResponderServer(cfg, Handler(cfg, FakeBackend(), facts=lambda: FACTS))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        time.sleep(0.6)  # 少なくとも数周は回る
        assert t.is_alive()
        c = connect_seqpacket(cfg.socket_path, 3)
        c.send(p.encode_request(1, "ping"))
        assert p.decode_response(c.recv(1000)).ok
        c.close()
    finally:
        srv.shutdown()
        t.join(5)
    assert not t.is_alive() and not cfg.socket_path.exists()
