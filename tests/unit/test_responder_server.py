"""responder の Handler(安全装置)と、ソケットのサーバ(接続元の確認・上限・不正な入力)。"""

from __future__ import annotations

import json
import logging
import os
import random
import threading
import time

import pytest
from response_helpers import DNS, FACTS, GATEWAY, LOCAL, Clock, responder_handler

from netsentinel.core.errors import IpcError
from netsentinel.ipc.sockets import connect_seqpacket
from netsentinel.response import protocol as p
from netsentinel.response.safety import parse_networks
from netsentinel.responder.backend import FakeBackend
from netsentinel.responder.server import MAX_CONNECTIONS, Handler, ResponderConfig, ResponderServer


def call(h: Handler, cmd: str, **args):
    r = p.decode_response(h.handle(p.encode_request(1, cmd, args), (1, 0)))
    return r.ok, (r.result if r.ok else (r.error_code, r.error_message))


def block(h, addr="203.0.113.9", direction="in", ttl=60, **kw):
    return call(h, "block", dir=direction, addr=addr, ttl_s=ttl, reason="t", **kw)


def test_block_list_unblock_flush_roundtrip() -> None:
    h, b = responder_handler()
    ok, res = block(h)
    assert ok and res["addr"] == "203.0.113.9" and res["replaced"] is False
    assert call(h, "list")[1]["entries"] == [{"dir": "in", "addr": "203.0.113.9", "expires_in_s": 60}]
    assert call(h, "unblock", dir="in", addr="203.0.113.9") == (True, {"removed": True})
    assert call(h, "unblock", dir="in", addr="203.0.113.9") == (True, {"removed": False})
    block(h)
    block(h, "203.0.113.10")
    assert call(h, "flush") == (True, {"removed": 2}) and b.list() == []


@pytest.mark.parametrize("addr", [GATEWAY, LOCAL, DNS, "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "fe80::1", "fd00::5", "::ffff:10.0.0.1",
                                  "192.0.2.77", "2001:db8:1::5"])
def test_responder_refuses_protected_and_special_addresses_on_its_own(addr) -> None:
    """core がどう言ってきても、responder が自分で拒否する(core が乗っ取られた場合を想定)。"""
    h, b = responder_handler(protect=parse_networks(["192.0.2.0/24", "2001:db8:1::/48"]))
    for d in ("in", "out"):
        ok, (code, _msg) = block(h, addr, d)
        assert not ok and code == "refused"
    assert b.list() == [] and not b.calls


def test_ttl_above_the_responder_limit_is_refused_not_clamped() -> None:
    h, b = responder_handler(max_ttl=300)
    assert block(h, ttl=300)[0] is True
    ok, (code, msg) = block(h, "203.0.113.10", ttl=301)
    assert not ok and code == "refused" and "300" in msg and len(b.list()) == 1


def test_limits_on_entries_and_on_new_blocks_per_minute() -> None:
    clk = Clock()
    h, b = responder_handler(clk, max_entries=3, max_new=100)
    for i in range(3):
        assert block(h, f"203.0.113.{i + 1}")[0]
    ok, (code, _m) = block(h, "203.0.113.50")
    assert not ok and code == "limit"
    assert block(h, "203.0.113.1", ttl=120)[0]  # すでにあるものの入れ直しは、件数を増やさない
    clk2 = Clock()
    h2, _ = responder_handler(clk2, max_new=3)
    for i in range(3):
        assert block(h2, f"203.0.113.{i + 1}")[0]
    assert block(h2, "203.0.113.9")[1][0] == "limit"
    clk2.advance(61)
    assert block(h2, "203.0.113.9")[0]


def test_rate_limit_counts_refreshes_too() -> None:
    h, _ = responder_handler(max_new=2)
    assert block(h)[0] and block(h)[0] and block(h)[1][0] == "limit"  # 同じものを入れ直し続けても、無限には許さない


def test_refused_requests_do_not_consume_the_rate_budget() -> None:
    h, _ = responder_handler(max_new=2)
    for _ in range(10):
        block(h, GATEWAY)
    assert block(h)[0] and block(h, "203.0.113.10")[0]


def test_facts_are_reread_so_a_new_gateway_is_protected_later() -> None:
    clk = Clock()
    box = {"facts": FACTS}
    h = responder_handler(clk)[0]
    h._facts_fn = lambda: box["facts"]  # noqa: SLF001
    assert block(h, "10.0.0.99")[0]
    from netsentinel.response.safety import HostFacts

    box["facts"] = HostFacts(local=FACTS.local, gateways=("10.0.0.99",), dns=())
    assert block(h, "10.0.0.99", "out")[0]  # 事実の再読み込みの間隔(10 秒)の内は、古い事実
    clk.advance(11)
    assert block(h, "10.0.0.99", "in")[1][0] == "refused"


def test_backend_failure_is_reported_and_the_handler_survives() -> None:
    h, b = responder_handler()
    b.fail = "nft が壊れています"
    ok, (code, msg) = block(h)
    assert not ok and code == "backend" and "壊れて" in msg
    b.fail = ""
    assert block(h)[0]


def test_unexpected_exception_does_not_escape_and_hides_details() -> None:
    h, b = responder_handler()
    b.list = lambda: (_ for _ in ()).throw(RuntimeError("secret path /etc/x"))  # type: ignore[method-assign]
    ok, (code, msg) = call(h, "list")
    assert not ok and code == "internal" and "secret" not in msg and "RuntimeError" in msg


def test_bad_requests_get_error_responses_with_the_request_id() -> None:
    h, _ = responder_handler()
    r = p.decode_response(h.handle(json.dumps({"v": 1, "id": 42, "cmd": "block", "args": {"dir": "in"}}).encode()))
    assert not r.ok and r.id == 42 and r.error_code == "bad_request"
    r = p.decode_response(h.handle(b"\xff\x00garbage"))
    assert not r.ok and r.error_code == "bad_request" and r.id == 0
    r = p.decode_response(h.handle(json.dumps({"v": 1, "id": 5, "cmd": "shell", "args": {}}).encode()))
    assert r.error_code == "unknown_command"


def test_fuzz_handler_never_raises_and_never_blocks_protected_addresses() -> None:
    rng = random.Random(99)
    h, b = responder_handler(max_new=600, max_entries=4096, protect=parse_networks(["192.0.2.0/24"]))
    addrs = ["203.0.113.9", GATEWAY, "::ffff:10.0.0.1", "192.0.2.5", "10.0.0.0/8", "x", "", "8.8.8.8", "fe80::1", "2001:db8::1", "1.2.3.4%e"]
    for _ in range(3000):
        args = {"dir": rng.choice(["in", "out", "x", 1]), "addr": rng.choice(addrs + [rng.randint(0, 9)]), "ttl_s": rng.choice([1, 60, 86400, 86401, 0, -1, True, "5", 1.5])}
        for k in list(args):
            if rng.random() < 0.05:
                del args[k]
        if rng.random() < 0.05:
            args["extra"] = 1
        data = p.encode_request(rng.randint(0, 5), rng.choice(["block", "block", "unblock", "list", "flush", "status", "ping", "nope"]), args)
        resp = p.decode_response(h.handle(data, (1, 0)))
        assert resp.ok or resp.error_code in {"bad_request", "refused", "limit", "unknown_command"}
    blocked = {e.addr for e in b.list()}
    assert not blocked & {GATEWAY, LOCAL, DNS, "192.0.2.5", "fe80::1"}


def test_audit_log_records_blocks_refusals_and_flush(caplog) -> None:
    h, _ = responder_handler()
    with caplog.at_level(logging.INFO, logger="netsentinel.responder.audit"):
        block(h, action_id=7)
        block(h, GATEWAY)
        call(h, "flush")
    recs = [json.loads(r.getMessage()) for r in caplog.records if r.name == "netsentinel.responder.audit"]
    assert [r["event"] for r in recs] == ["block", "rejected", "flush"]
    assert recs[0]["action_id"] == 7 and recs[0]["peer_uid"] == 0 and recs[1]["code"] == "refused" and recs[1]["args"]["addr"] == GATEWAY


def test_status_reports_limits_and_counters() -> None:
    h, _ = responder_handler(max_ttl=500, max_entries=9)
    block(h)
    ok, st = call(h, "status")
    assert ok and st["entries"] == 1 and st["max_ttl_s"] == 500 and st["max_entries"] == 9 and st["protected_count"] >= 3 and st["counters"]["blocked"] == 1


# ---------------------------------------------------------------- ソケット

@pytest.fixture
def server(tmp_path):
    clk = Clock()
    backend = FakeBackend(clk.mono)
    cfg = ResponderConfig(tmp_path / "run" / "r.sock", frozenset({os.geteuid()}), (), 3600, 64, 600)
    srv = ResponderServer(cfg, Handler(cfg, backend, clock=clk.mono, facts=lambda: FACTS))
    srv.start()
    yield srv, cfg, backend
    srv.close()


def rpc(sock, cmd, **args):
    sock.send(p.encode_request(1, cmd, args))
    r = p.decode_response(sock.recv(65536))
    return r.ok, (r.result if r.ok else r.error_code)


def test_server_speaks_the_protocol_over_a_real_socket(server) -> None:
    srv, cfg, backend = server
    c = connect_seqpacket(cfg.socket_path, 3)
    assert rpc(c, "ping") == (True, {})
    assert rpc(c, "block", dir="out", addr="198.51.100.4", ttl_s=30)[0] and [e.addr for e in backend.list()] == ["198.51.100.4"]
    assert rpc(c, "block", dir="out", addr=GATEWAY, ttl_s=30) == (False, "refused")
    c.send(b"garbage")
    assert p.decode_response(c.recv(65536)).error_code == "bad_request"
    assert rpc(c, "ping")[0]  # 不正な入力のあとも、接続は使える
    c.close()
    assert (cfg.socket_path.stat().st_mode & 0o777) == 0o660


def test_peers_with_other_uids_are_disconnected_without_a_response(tmp_path, caplog) -> None:
    cfg = ResponderConfig(tmp_path / "r.sock", frozenset({os.geteuid() + 12345}), (), 3600, 64, 600)
    srv = ResponderServer(cfg, Handler(cfg, FakeBackend(), facts=lambda: FACTS))
    srv.start()
    try:
        with caplog.at_level(logging.INFO, logger="netsentinel.responder.audit"):
            c = connect_seqpacket(cfg.socket_path, 3)
            try:
                c.send(p.encode_request(1, "flush"))
                assert c.recv(100) == b""
            except OSError:
                pass
            c.close()
            time.sleep(0.2)
        assert srv.denied == 1 and any("denied_peer" in r.getMessage() for r in caplog.records)
    finally:
        srv.close()


def test_connection_limit(server) -> None:
    srv, cfg, _ = server
    held = [connect_seqpacket(cfg.socket_path, 3) for _ in range(MAX_CONNECTIONS)]
    for c in held:
        assert rpc(c, "ping")[0]
    extra = connect_seqpacket(cfg.socket_path, 3)
    try:
        extra.send(p.encode_request(1, "ping"))
        assert extra.recv(100) == b""  # 上限を超えた接続は、閉じられる
    except OSError:
        pass
    assert srv.rejected_busy >= 1
    held[0].close()
    time.sleep(0.3)
    again = connect_seqpacket(cfg.socket_path, 3)
    assert rpc(again, "ping")[0]
    for c in (*held[1:], again, extra):
        c.close()


def test_concurrent_clients_share_one_consistent_state(server) -> None:
    srv, cfg, backend = server
    errors: list = []

    def worker(n: int) -> None:
        try:
            c = connect_seqpacket(cfg.socket_path, 5)
            for i in range(20):
                ok, _ = rpc(c, "block", dir="in", addr=f"198.51.100.{n * 20 + i + 1}", ttl_s=60)
                assert ok
            c.close()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    ts = [threading.Thread(target=worker, args=(n,)) for n in range(3)]
    [t.start() for t in ts]
    [t.join(20) for t in ts]
    assert not errors and len(backend.list()) == 60


def test_stale_socket_is_replaced_and_a_live_one_is_refused(tmp_path) -> None:
    cfg = ResponderConfig(tmp_path / "r.sock", frozenset({os.geteuid()}), (), 3600, 64, 600)
    a = ResponderServer(cfg, Handler(cfg, FakeBackend(), facts=lambda: FACTS))
    a.start()
    with pytest.raises(IpcError):
        ResponderServer(cfg, Handler(cfg, FakeBackend(), facts=lambda: FACTS)).start()  # すでに動いている
    a.close()
    assert not cfg.socket_path.exists()  # 閉じるとソケットのファイルも消える


def test_config_validation() -> None:
    with pytest.raises(ValueError):
        ResponderConfig(None, frozenset())  # type: ignore[arg-type]
    for kw in ({"max_ttl_s": 0}, {"max_ttl_s": 8 * 86400}, {"max_entries": 0}, {"max_entries": 5000}, {"max_new_per_min": 0}):
        with pytest.raises(ValueError):
            ResponderConfig(None, frozenset({1}), **kw)  # type: ignore[arg-type]


def test_app_argument_parsing(tmp_path) -> None:
    from netsentinel.responder import app

    ns = app.build_parser().parse_args(["--socket", str(tmp_path / "x"), "--allow-uid", "1000", "--protect", "10.0.0.0/8", "--max-ttl", "60", "--fake-backend"])
    cfg = app.build_config(ns, {}, 1000)
    assert cfg.allowed_uids == {1000} and cfg.max_ttl_s == 60 and len(cfg.protect) == 1 and cfg.socket_uid is None
    # sudo 経由(root + SUDO_UID)だけ、SUDO_* を信用する
    ns2 = app.build_parser().parse_args(["--fake-backend"])
    assert app.build_config(ns2, {"SUDO_UID": "1000", "SUDO_GID": "1000"}, 0).allowed_uids == {1000}
    assert app.build_config(ns2, {"SUDO_UID": "1000"}, 500).allowed_uids == {500}
    with pytest.raises(ValueError):
        app.build_config(app.build_parser().parse_args(["--protect", "nope", "--fake-backend"]), {}, 1)
    with pytest.raises(ValueError):
        app.build_config(app.build_parser().parse_args(["--nft", "nft"]), {}, 1)
    assert isinstance(app.make_backend(ns), FakeBackend)
