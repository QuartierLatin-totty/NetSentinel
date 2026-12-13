"""API サーバ(HTTP)の防御。実際のソケットを通す。"""

from __future__ import annotations

import socket
import threading
import time

import pytest
from api_helpers import TOKEN, Api, status_of

from netsentinel.api import ApiContext, ApiServer, SnapshotHub
from netsentinel.config import ApiSection
from netsentinel.core.errors import ApiError


@pytest.fixture
def api():
    with Api() as a:
        a.hub.publish(lambda: {"time": "t", "health": {"level": "OK"}, "dns": {"top": [{"key": "evil\x1b[2J‮.example\n"}]}})
        yield a


def err_code(resp) -> str:
    return resp.json()["error"]["code"]


# ---------------------------------------------------------------- 認証
def test_healthz_needs_no_token_and_says_nothing(api) -> None:
    r = api.get("/healthz", auth=False)
    assert r.status == 200 and r.json() == {"ok": True}


@pytest.mark.parametrize("auth", [None, "", "Bearer", f"Bearer {TOKEN}x", f"Bearer {TOKEN[:-1]}", f"Basic {TOKEN}", TOKEN, f"Bearer  {TOKEN}"])
def test_every_endpoint_requires_the_exact_bearer_token(api, auth) -> None:
    for path in ("/api/v1/status", "/api/v1/snapshot", "/api/v1/flows", "/api/v1/nope", "/api/", "/nope"):
        h = {} if auth is None else {"Authorization": auth}
        r = api.get(path, h, auth=False)
        assert r.status == 401 and err_code(r) == "unauthorized", (path, auth)
        assert r.headers["www-authenticate"] == "Bearer"


def test_unknown_paths_do_not_reveal_which_routes_exist_without_a_token(api) -> None:
    assert api.get("/api/v1/status", auth=False).status == api.get("/api/v1/zzz", auth=False).status == 401


def test_token_in_the_query_string_is_not_accepted(api) -> None:
    assert api.get(f"/api/v1/status?token={TOKEN}", auth=False).status == 401
    assert api.get(f"/api/v1/status?access_token={TOKEN}").status == 400  # トークンは URL に載せない(不明なパラメータ)


def test_authorized_request_succeeds(api) -> None:
    r = api.get("/api/v1/status")
    assert r.status == 200 and r.json()["version"] == "test"


def test_failed_logins_are_counted_and_the_token_is_never_logged(api, caplog) -> None:
    caplog.set_level("DEBUG", logger="netsentinel.api")
    for _ in range(3):
        api.get("/api/v1/status", {"Authorization": "Bearer wrong-token-value-1234567890-abcdefghij"}, auth=False)
    api.get("/api/v1/status")
    st = api.get("/api/v1/status").json()["api"]
    assert st["unauthorized"] == 3
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "wrong-token-value" not in text and TOKEN not in text


def test_auth_failure_log_is_rate_limited(api, caplog) -> None:
    caplog.set_level("WARNING", logger="netsentinel.api")
    for _ in range(30):
        api.get("/api/v1/status", auth=False)
    assert sum("認証に失敗" in r.getMessage() for r in caplog.records) == 1  # ログを埋められない(10 秒に 1 回)


# ---------------------------------------------------------------- Host / Origin
@pytest.mark.parametrize("host", ["evil.com", "evil.com:%d", "127.0.0.1", "localhost.evil.com:%d", "0.0.0.0:%d", ""])
def test_wrong_host_is_rejected_even_with_a_valid_token(api, host) -> None:
    h = host % api.port if "%d" in host else host
    r = api.get("/api/v1/status", {"Host": h})
    assert r.status in (400, 403) and err_code(r) in ("bad_host", "bad_request")


def test_dns_rebinding_attempt_is_blocked(api) -> None:
    """攻撃者のドメインが 127.0.0.1 に解決されても、Host は攻撃者のドメインのまま。"""
    r = api.get("/api/v1/snapshot", {"Host": f"attacker.example:{api.port}", "Origin": f"http://attacker.example:{api.port}"})
    assert r.status == 403 and err_code(r) == "bad_host"


def test_localhost_names_are_allowed(api) -> None:
    for host in (f"localhost:{api.port}", f"127.0.0.1:{api.port}", f"[::1]:{api.port}"):
        assert api.get("/api/v1/status", {"Host": host}).status == 200


@pytest.mark.parametrize("origin", ["http://evil.com", "null", "https://127.0.0.1:%d", "http://127.0.0.1:1", "http://localhost", "file://"])
def test_foreign_origin_is_rejected(api, origin) -> None:
    o = origin % api.port if "%d" in origin else origin
    r = api.get("/api/v1/status", {"Origin": o})
    assert r.status == 403 and err_code(r) == "bad_origin"
    assert api.get("/api/v1/status").json()["api"]["rejected_origin"] >= 1


def test_own_origin_and_missing_origin_are_allowed(api) -> None:
    assert api.get("/api/v1/status", {"Origin": api.origin}).status == 200
    assert api.get("/api/v1/status").status == 200  # curl など


def test_extra_allowed_origins() -> None:
    with Api(allowed_origins=("https://dash.example",)) as a:
        assert a.get("/api/v1/status", {"Origin": "https://dash.example"}).status == 200
        assert a.get("/api/v1/status", {"Origin": "https://other.example"}).status == 403


def test_host_and_origin_are_checked_before_the_token_and_before_routing(api) -> None:
    r = api.get("/api/v1/nope", {"Origin": "http://evil.com"}, auth=False)
    assert r.status == 403  # トークンが無くても、まず Origin で断る


def test_no_cors_headers_are_ever_sent(api) -> None:
    for r in (api.get("/api/v1/status", {"Origin": api.origin}), api.get("/api/v1/status", auth=False), api.get("/healthz", {"Origin": api.origin}),
              api.get("/api/v1/status", {"Origin": "http://evil.com"})):
        assert not any(k.startswith("access-control-") for k in r.headers), r.headers


def test_duplicate_host_headers_are_rejected(api) -> None:
    raw = (f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\nHost: evil.com\r\n\r\n").encode()
    assert status_of(api.raw(raw)) == 400


def test_duplicate_origin_headers_are_rejected(api) -> None:
    raw = (f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\nOrigin: {api.origin}\r\nOrigin: http://evil.com\r\n\r\n").encode()
    assert status_of(api.raw(raw)) == 403


def test_missing_host_header_is_rejected(api) -> None:
    assert status_of(api.raw(b"GET /healthz HTTP/1.1\r\n\r\n")) == 400
    assert status_of(api.raw(b"GET /healthz HTTP/1.0\r\n\r\n")) == 400


# ---------------------------------------------------------------- メソッド・本文・大きさ
@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
def test_only_get_is_allowed(api, method) -> None:
    r = api.get("/api/v1/status", method=method)
    assert r.status == 405 and r.headers["allow"] == "GET"


def test_405_comes_before_authentication_and_leaks_nothing(api) -> None:
    r = api.get("/api/v1/flows", method="POST", auth=False, body=b"x=1")
    assert r.status == 405


def test_unknown_methods_get_a_json_error(api) -> None:
    out = api.raw(f"BREW /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\n\r\n".encode())
    assert status_of(out) == 501 and b"application/json" in out and b"<html" not in out.lower()


def test_get_with_a_body_is_rejected(api) -> None:
    raw = (f"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 5\r\n\r\nhello").encode()
    assert status_of(api.raw(raw)) == 400
    raw = (f"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\nAuthorization: Bearer {TOKEN}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").encode()
    assert status_of(api.raw(raw)) == 400


def test_huge_headers_are_refused_with_431(api) -> None:
    raw = f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\nX-Pad: {'a' * 20000}\r\n\r\n".encode()
    out = api.raw(raw)
    assert status_of(out) in (431, 400)
    many = f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\n" + "".join(f"X-{i}: v\r\n" for i in range(3000)) + "\r\n"
    assert status_of(api.raw(many.encode())) in (431, 400)
    assert api.get("/healthz", auth=False).status == 200  # そのあとも普通に動く


def test_huge_request_line_is_refused(api) -> None:
    out = api.raw(f"GET /{'a' * 70000} HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\n\r\n".encode())
    assert status_of(out) in (414, 431, 400, 0)
    assert status_of(api.raw(f"GET /{'a' * 3000} HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\n\r\n".encode())) == 414


@pytest.mark.parametrize("target", ["//evil.com/api/v1/status", "http://evil.com/api/v1/status", "*", "api/v1/status", "/a b", "/\x00"])
def test_odd_request_targets_are_rejected(api, target) -> None:
    out = api.raw(f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n".encode())
    assert status_of(out) in (400, 404, 0, 401, 403), (target, out[:80])
    assert b"200 OK" not in out.split(b"\r\n", 1)[0]


def test_garbage_does_not_kill_the_server(api) -> None:
    for junk in (b"\x00\x01\x02\r\n\r\n", b"GET\r\n\r\n", b"\xff" * 100 + b"\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n", b"", b"\r\n" * 50):
        api.raw(junk, timeout=2)
    assert api.get("/api/v1/status").status == 200


def test_query_string_attacks(api) -> None:
    for q in ("limit=%00", "limit=1%26limit=2", "a=" + "%41" * 600, "%", "limit=1;limit=2"):
        r = api.get(f"/api/v1/flows/active?{q}")
        assert r.status in (400, 414), q


# ---------------------------------------------------------------- 応答の形
def test_response_headers_are_hardened(api) -> None:
    r = api.get("/api/v1/status")
    h = r.headers
    assert h["content-type"] == "application/json" and h["x-content-type-options"] == "nosniff" and h["cache-control"] == "no-store"
    assert "default-src 'none'" in h["content-security-policy"] and h["referrer-policy"] == "no-referrer"
    assert h["connection"] == "close" and "python" not in h.get("server", "").lower() and h["server"] == "netsentinel"


def test_errors_are_json_with_a_stable_shape_and_dont_echo_input(api) -> None:
    r = api.get("/api/v1/flows/active?evil=<script>alert(1)</script>")
    assert r.status == 400 and set(r.json()["error"]) == {"code", "message"}
    assert b"<script>" not in r.body  # 入力をそのまま返さない(JSON でも、ASCII エスケープされる)


def test_packet_derived_strings_are_escaped_in_the_json(api) -> None:
    r = api.get("/api/v1/snapshot")
    assert r.body.isascii() and b"\x1b" not in r.body and b"\\u001b" in r.body and b"\\u202e" in r.body and b"\\n" in r.body
    assert r.json()["data"]["dns"]["top"][0]["key"] == "evil\x1b[2J‮.example\n"  # 戻せる(UI がエスケープして表示する)


def test_internal_errors_are_500_without_details(api, caplog) -> None:
    def boom(n, by):
        raise RuntimeError("secret internal detail /etc/shadow")

    api.ctx.active_flows = boom
    r = api.get("/api/v1/flows/active")
    assert r.status == 500 and r.json()["error"]["code"] == "internal_error" and b"shadow" not in r.body
    assert api.get("/api/v1/status").status == 200  # 続けられる


# ---------------------------------------------------------------- 時間・数の上限
def test_slow_request_is_dropped_after_the_timeout() -> None:
    with Api(request_timeout_s=0.5) as a:
        s = socket.create_connection((a.host, a.port), timeout=5)
        s.sendall(b"GET /healthz HTTP/1.1\r\n")
        t0 = time.monotonic()
        data = b""
        try:
            while chunk := s.recv(1024):
                data += chunk
        except OSError:
            pass
        assert time.monotonic() - t0 < 3  # 待たされ続けない
        s.close()
        assert a.get("/api/v1/status").status == 200


def test_slowloris_total_time_is_bounded_even_if_bytes_keep_trickling() -> None:
    with Api(request_timeout_s=0.6) as a:
        s = socket.create_connection((a.host, a.port), timeout=5)
        t0 = time.monotonic()
        closed = False
        try:
            for ch in b"GET /healthz HTTP/1.1\r\nHost: x\r\nX-A: " + b"a" * 200:
                s.sendall(bytes([ch]))
                time.sleep(0.05)  # 1 バイトずつ、受信 1 回ごとのタイムアウトより短い間隔で送り続ける
        except OSError:
            closed = True
        assert closed or time.monotonic() - t0 < 5
        assert time.monotonic() - t0 < 3, "合計の時間で切れていない"
        s.close()


def test_connection_limit() -> None:
    with Api(max_connections=3, max_ws_clients=1, request_timeout_s=3) as a:
        held = [socket.create_connection((a.host, a.port)) for _ in range(3)]  # 何も送らずに居座る
        time.sleep(0.3)
        extra = socket.create_connection((a.host, a.port), timeout=3)
        out = extra.recv(1024)
        assert out.startswith(b"HTTP/1.1 503")
        extra.close()
        for s in held:
            s.close()
        time.sleep(0.3)
        assert a.get("/api/v1/status").json()["api"]["conn_rejected"] >= 1


def test_many_concurrent_clients_all_succeed(api) -> None:
    results = []

    def worker() -> None:
        for _ in range(20):
            results.append(api.get("/api/v1/snapshot").status)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert results.count(200) == 160


# ---------------------------------------------------------------- 起動・停止
def test_binds_only_to_loopback_and_reports_the_address(api) -> None:
    assert api.host == "127.0.0.1" and api.port > 0
    srv_sock = api.server._httpd.socket
    assert srv_sock.getsockname()[0] == "127.0.0.1"


def test_ipv6_loopback_works() -> None:
    try:
        socket.socket(socket.AF_INET6).bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 が使えない環境")
    with Api(host="::1") as a:
        assert a.host == "::1"
        assert a.get("/api/v1/status", {"Host": f"[::1]:{a.port}"}).status == 200


def test_port_in_use_is_an_api_error() -> None:
    with Api() as a:
        srv = ApiServer(ApiSection(enabled=True, port=a.port), ApiContext(hub=SnapshotHub()), TOKEN)
        with pytest.raises(ApiError, match="待ち受けられません"):
            srv.start()


def test_close_is_prompt_idempotent_and_frees_the_port() -> None:
    a = Api()
    a.__enter__()
    port = a.port
    t0 = time.monotonic()
    a.server.close()
    a.server.close()
    assert time.monotonic() - t0 < 2
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1)
    with Api(port=port) as b:  # すぐ同じ番号で起動し直せる
        assert b.get("/api/v1/status").status == 200


def test_stats_are_exposed_through_status(api) -> None:
    api.get("/api/v1/status", method="POST")
    st = api.get("/api/v1/status").json()["api"]
    assert st["method_not_allowed"] == 1 and st["requests"] >= 1 and st["ws_open"] == 0


# ---------------------------------------------------------------- 変異テストで見つかった穴
def test_peers_that_are_not_loopback_are_refused_before_any_work(api) -> None:
    httpd = api.server._httpd
    assert httpd.verify_request(None, ("127.0.0.1", 1)) and httpd.verify_request(None, ("::1", 1, 0, 0))
    for peer in ("10.0.0.5", "192.168.1.1", "8.8.8.8", "::ffff:10.0.0.5", "2001:db8::1", "1127.0.0.1"):
        assert not httpd.verify_request(None, (peer, 1)), peer
    assert api.get("/api/v1/status").json()["api"]["conn_rejected"] == 5 + 1
