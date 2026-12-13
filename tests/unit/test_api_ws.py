"""WebSocket: 握手の検証・認証・1Hz の配信・遅い/壊れたクライアント・上限・停止。実際のソケットを通す。"""

from __future__ import annotations

import threading
import time

import pytest
from api_helpers import TOKEN, Api, WsClient, client_frame
from conftest import wait_for


@pytest.fixture
def api():
    with Api(ws_auth_timeout_s=1.0) as a:
        a.hub.publish(lambda: {"time": "t0", "n": 0})
        yield a


def authed_client(api: Api, **kw) -> WsClient:
    c = api.ws(**kw)
    assert c.status == 101
    c.auth()
    assert c.recv_json(kinds=("auth_ok",))["type"] == "auth_ok"
    return c


# ---------------------------------------------------------------- 握手
def test_handshake_succeeds_and_accept_key_is_correct(api) -> None:
    with api.ws() as c:
        assert c.status == 101 and c.accept_ok
        assert c.headers["upgrade"].lower() == "websocket" and c.headers["connection"].lower() == "upgrade"
        hello = c.recv_json()
        assert hello["type"] == "hello" and hello["auth_required"] is True and hello["version"] == 1


@pytest.mark.parametrize("kw,status,code", [
    (dict(upgrade=False), 426, "upgrade_required"),
    (dict(version="8"), 426, "bad_version"), (dict(version=None), 426, "bad_version"),
    (dict(key="short"), 400, "bad_request"), (dict(key="AAAAAAAAAAAAAAAAAAAAAAAA"), 400, "bad_request"),
    (dict(origin="http://evil.com"), 403, "bad_origin"), (dict(origin="null"), 403, "bad_origin"),
    (dict(host_header="evil.com"), 403, "bad_host"),
    (dict(token_header="wrong-token-value-1234567890-abcdefghijk"), 401, "unauthorized"),
])
def test_bad_handshakes_are_rejected_before_upgrading(api, kw, status, code) -> None:
    with api.ws(**kw) as c:
        assert c.status == status, c.status
        import json
        assert json.loads(c.buf)["error"]["code"] == code


def test_a_browser_page_on_another_site_cannot_open_a_websocket(api) -> None:
    """ブラウザの WebSocket は同一オリジン制約を受けない(接続できてしまう)ので、サーバが Origin で断る。"""
    with api.ws(origin="https://attacker.example") as c:
        assert c.status == 403


def test_non_browser_client_without_origin_is_allowed(api) -> None:
    with api.ws(origin=None) as c:
        assert c.status == 101


def test_websocket_path_requires_get_and_exact_path(api) -> None:
    with api.ws(path="/api/v1/ws2") as c:
        assert c.status == 401  # 認証が先(ルートの有無を教えない)
    with api.ws(path="/api/v1/ws/") as c:
        assert c.status == 401


def test_header_auth_skips_the_first_message(api) -> None:
    with api.ws(token_header=TOKEN) as c:
        assert c.status == 101
        assert c.recv_json()["auth_required"] is False
        snap = c.recv_json(kinds=("snapshot",))
        assert snap["seq"] == 1 and snap["data"]["n"] == 0


# ---------------------------------------------------------------- 認証(最初のメッセージ)
def test_no_snapshot_is_sent_before_authentication() -> None:
    with Api(ws_auth_timeout_s=5) as api:
        api.hub.publish(lambda: {"n": 0})
        with api.ws() as c:
            c.recv_json()  # hello
            deadline = time.monotonic() + 0.8
            while time.monotonic() < deadline:
                f = c.recv_frame(0.1)
                assert f is None or f[0] != 1, f  # 認証するまで、テキスト(データ)は来ない(ping は来てよい)


def test_first_message_auth_then_snapshots(api) -> None:
    with authed_client(api) as c:
        snap = c.recv_json(kinds=("snapshot",))
        assert snap["seq"] == 1 and snap["data"] == {"time": "t0", "n": 0}
        api.hub.publish(lambda: {"time": "t1", "n": 1})
        assert c.recv_json(kinds=("snapshot",))["data"]["n"] == 1


@pytest.mark.parametrize("bad", [
    {"type": "auth", "token": "wrong-token-value-1234567890-abcdefghijk"}, {"type": "auth"}, {"type": "auth", "token": 123},
    {"type": "auth", "token": None}, {"type": "auth", "token": TOKEN + " "},
])
def test_wrong_token_closes_with_4401(api, bad) -> None:
    with api.ws() as c:
        c.recv_json()
        c.send_json(bad)
        assert c.wait_close() == 4401
    assert api.get("/api/v1/status").json()["api"]["unauthorized"] >= 1


@pytest.mark.parametrize("first", ['{"type":"ping"}', '{"type":"subscribe"}', "not json", "[]", "123", '"auth"'])
def test_anything_but_auth_first_closes_with_4401(api, first) -> None:
    with api.ws() as c:
        c.recv_json()
        c.send_text(first)
        assert c.wait_close() == 4401


def test_auth_timeout(api) -> None:
    with api.ws() as c:
        t0 = time.monotonic()
        assert c.wait_close(5) == 4401
        assert 0.8 <= time.monotonic() - t0 < 3  # ws_auth_timeout_s = 1.0


def test_auth_can_be_repeated_harmlessly(api) -> None:
    with authed_client(api) as c:
        c.auth("anything")  # すでに認証済み
        assert c.recv_json(kinds=("auth_ok", "error"))["type"] == "auth_ok"


def test_ping_pong_after_auth(api) -> None:
    with authed_client(api) as c:
        c.send_json({"type": "ping"})
        assert c.recv_json(kinds=("pong",))["type"] == "pong"
        c.send_frame(0x9, b"hi")  # WebSocket の ping には pong(同じ中身)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            f = c.recv_frame(0.5)
            if f and f[0] == 0xA:
                assert f[1] == b"hi"
                break
        else:
            raise AssertionError("pong が来ない")


def test_unknown_message_after_auth_closes_with_policy_violation(api) -> None:
    with authed_client(api) as c:
        c.send_json({"type": "subscribe", "topics": ["everything"]})
        assert c.recv_json(kinds=("error",))["code"] == "bad_message"
        assert c.wait_close() == 1008


def test_json_that_is_not_an_object_is_rejected(api) -> None:
    with authed_client(api) as c:
        c.send_text("[1,2,3]")
        assert c.wait_close() == 1008


# ---------------------------------------------------------------- 配信
def test_every_client_gets_the_same_snapshot_bytes_and_only_the_latest(api) -> None:
    clients = [authed_client(api) for _ in range(4)]
    try:
        for c in clients:
            assert c.recv_json(kinds=("snapshot",))["data"]["n"] == 0
        for i in range(1, 30):  # 速く 29 回出す
            api.hub.publish(lambda i=i: {"time": f"t{i}", "n": i})
        for c in clients:
            last = None
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                try:
                    last = c.recv_json(0.3, kinds=("snapshot",))
                except TimeoutError:
                    break
            assert last is not None and last["data"]["n"] == 29 and last["seq"] == 30  # 最後は必ず最新に追いつく
    finally:
        for c in clients:
            c.close()


def test_snapshot_message_is_ascii_json_with_escaped_controls(api) -> None:
    api.hub.publish(lambda: {"dns": "a\x1b[31mb‮ "})
    with authed_client(api) as c:
        while True:
            f = c.recv_frame(3)
            assert f is not None
            if f[0] == 1 and b"snapshot" in f[1] and b"dns" in f[1]:
                assert f[1].isascii() and b"\x1b" not in f[1] and b"\\u001b" in f[1]
                break


def test_large_snapshots_are_delivered_intact(api) -> None:
    big = {"items": ["x" * 100 + str(i) for i in range(3000)]}  # 約 300 KB(16 ビット長を超える)
    api.hub.publish(lambda: big)
    with authed_client(api) as c:
        got = c.recv_json(kinds=("snapshot",), timeout=5)
        assert got["data"] == big


def test_clients_that_connect_late_get_the_current_snapshot_immediately(api) -> None:
    api.hub.publish(lambda: {"n": 7})
    with authed_client(api) as c:
        assert c.recv_json(kinds=("snapshot",), timeout=2)["data"]["n"] == 7  # 次の 1 秒を待たない


# ---------------------------------------------------------------- 遅い・壊れたクライアント
def test_a_client_that_never_reads_is_dropped_and_others_are_unaffected() -> None:
    with Api(ws_send_timeout_s=0.5, ws_auth_timeout_s=5) as api:
        big = {"pad": "x" * 200_000}
        api.hub.publish(lambda: big)
        slow = authed_client(api)
        slow.sock.setsockopt(__import__("socket").SOL_SOCKET, __import__("socket").SO_RCVBUF, 2048)  # 読まない(受信バッファも小さく)
        good = authed_client(api)
        stop = threading.Event()

        def publisher() -> None:
            i = 0
            while not stop.is_set():
                i += 1
                api.hub.publish(lambda i=i: {"pad": "y" * 200_000, "i": i})
                time.sleep(0.05)

        t = threading.Thread(target=publisher)
        t.start()
        try:
            assert wait_for(lambda: api.server.stats()["ws_slow_dropped"] >= 1, timeout=15)  # 遅いクライアントを切った
            seen = 0
            deadline = time.monotonic() + 5
            while seen < 3 and time.monotonic() < deadline:
                try:
                    good.recv_json(1, kinds=("snapshot",))
                    seen += 1
                except TimeoutError:
                    pass
            assert seen >= 3  # 普通のクライアントは、ずっと受け取れている
            assert api.get("/api/v1/status").status == 200  # REST も詰まらない
        finally:
            stop.set()
            t.join(5)
            slow.close()
            good.close()
        assert wait_for(lambda: api.server.stats()["ws_open"] == 0, timeout=5)


def test_client_that_disconnects_abruptly_is_cleaned_up(api) -> None:
    for _ in range(5):
        c = authed_client(api)
        c.sock.close()  # close フレームなしで切る
    assert wait_for(lambda: api.server.stats()["ws_open"] == 0, timeout=5)
    assert api.get("/api/v1/status").status == 200


def test_client_that_never_answers_pings_is_dropped() -> None:
    with Api(ws_idle_timeout_s=1.2, ws_auth_timeout_s=5) as api:
        api.hub.publish(lambda: {"n": 0})
        c = api.ws(token_header=TOKEN)  # 認証済みで接続して、そのあと何も返さない(pong も送らない)
        assert c.status == 101
        t0 = time.monotonic()
        code = c.wait_close(6, answer_pings=False)
        assert code in (1001, -1) and time.monotonic() - t0 < 5
        assert wait_for(lambda: api.server.stats()["ws_idle_dropped"] == 1, timeout=3)
        c.close()


def test_a_client_that_answers_pings_stays_connected() -> None:
    with Api(ws_idle_timeout_s=1.2, ws_auth_timeout_s=5) as api:
        api.hub.publish(lambda: {"n": 0})
        c = api.ws(token_header=TOKEN)
        deadline = time.monotonic() + 3.5  # idle(1.2 秒)より長く
        pings = 0
        while time.monotonic() < deadline:
            f = c.recv_frame(0.3)
            if f and f[0] == 0x9:
                pings += 1
                c.send_frame(0xA, f[1])
        assert pings >= 2 and api.server.stats()["ws_open"] == 1
        c.close()


# ---------------------------------------------------------------- プロトコル違反
@pytest.mark.parametrize("data,code", [
    (client_frame(0x1, b"{}", mask=False), 1002), (client_frame(0x1, b"{}", rsv=1), 1002), (client_frame(0x3, b""), 1002),
    (client_frame(0x2, b"\x00"), 1003), (client_frame(0x1, b"\xff\xfe"), 1007), (client_frame(0x1, b"x" * 5000), 1009),
    (client_frame(0x9, b"x" * 126), 1002), (client_frame(0x0, b"x"), 1002), (client_frame(0x1, b"x", force_len="16"), 1002),
])
def test_protocol_violations_close_with_the_matching_code(api, data, code) -> None:
    with authed_client(api) as c:
        c.send_raw(data)
        assert c.wait_close() == code
    assert api.get("/api/v1/status").json()["api"]["ws_protocol_errors"] >= 1


def test_fragmented_auth_message_works(api) -> None:
    import json

    with api.ws() as c:
        c.recv_json()
        raw = json.dumps({"type": "auth", "token": TOKEN}).encode()
        c.send_frame(0x1, raw[:10], fin=False)
        c.send_frame(0x9, b"")
        c.send_frame(0x0, raw[10:])
        assert c.recv_json(kinds=("auth_ok",))["type"] == "auth_ok"


def test_message_flood_is_cut_off(api) -> None:
    with authed_client(api) as c:
        for _ in range(60):
            try:
                c.send_json({"type": "ping"})
            except OSError:
                break
        assert c.wait_close(5) in (1008, -1)


def test_client_close_is_echoed(api) -> None:
    with authed_client(api) as c:
        c.send_frame(0x8, (1000).to_bytes(2, "big") + b"bye")
        assert c.wait_close() == 1000
        assert c.closed_by_server(3)


# ---------------------------------------------------------------- 上限・停止
def test_websocket_client_limit() -> None:
    with Api(max_ws_clients=2, max_connections=8, ws_auth_timeout_s=5) as api:
        a, b = api.ws(), api.ws()
        assert a.status == b.status == 101
        c = api.ws()
        assert c.status == 503
        assert wait_for(lambda: api.server.stats()["ws_rejected_full"] == 1)
        a.close()
        assert wait_for(lambda: api.server.stats()["ws_open"] == 1, timeout=5)
        d = api.ws()
        assert d.status == 101  # 空いたらまた入れる
        for x in (b, c, d):
            x.close()


def test_server_close_sends_1001_to_every_client_quickly() -> None:
    api = Api(ws_auth_timeout_s=5)
    api.__enter__()
    clients = [api.ws(token_header=TOKEN) for _ in range(5)]
    for c in clients:
        c.recv_json()
    t0 = time.monotonic()
    api.server.close()
    codes = [c.wait_close(3) for c in clients]
    assert codes == [1001] * 5 and time.monotonic() - t0 < 3
    for c in clients:
        c.close()


def test_hub_close_does_not_leave_waiters_hanging() -> None:
    api = Api()
    api.__enter__()
    c = api.ws(token_header=TOKEN)
    api.hub.close()
    t0 = time.monotonic()
    api.server.close()
    assert time.monotonic() - t0 < 3
    c.close()


def test_websocket_stats_in_status(api) -> None:
    c = authed_client(api)
    st = api.get("/api/v1/status").json()["api"]
    assert st["ws_open"] == 1 and st["ws_total"] == 1
    c.close()
    assert wait_for(lambda: api.get("/api/v1/status").json()["api"]["ws_open"] == 0, timeout=5)


# ---------------------------------------------------------------- 変異テストで見つかった穴
def test_connection_header_must_name_upgrade(api) -> None:
    with api.ws(upgrade=False, extra={"Upgrade": "websocket", "Connection": "close"}) as c:
        assert c.status == 426
    with api.ws(upgrade=False, extra={"Connection": "Upgrade"}) as c:
        assert c.status == 426  # Upgrade ヘッダが無い
    with api.ws(upgrade=False, extra={"Upgrade": "websocket", "Connection": "keep-alive, Upgrade"}) as c:
        assert c.status == 101  # 複数の値でもよい


def test_a_frame_sent_right_behind_the_handshake_is_not_lost(api) -> None:
    """握手の要求と最初のメッセージを一度に送っても、読み過ぎて失わない(バッファに残さない)。"""
    import json

    c = api.ws(handshake=False)
    c.send_raw(c.request + client_frame(0x1, json.dumps({"type": "auth", "token": TOKEN}).encode()))
    c.handshake(send=False)
    assert c.status == 101
    assert c.recv_json(kinds=("auth_ok",))["type"] == "auth_ok"
    c.close()
