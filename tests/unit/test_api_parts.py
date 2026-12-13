"""API の部品: 認証・Host/Origin 検査・クエリ・設定・トークン・SnapshotHub。"""

from __future__ import annotations

import os
import stat
import threading
import time

import pytest
from api_helpers import TOKEN

from netsentinel.api import SnapshotHub, TokenAuth, new_token, write_token_file
from netsentinel.api.auth import bearer_token
from netsentinel.api.guard import Guard
from netsentinel.api.hub import dumps
from netsentinel.api.params import ApiHttpError, p_int, p_ip, p_time, parse_query
from netsentinel.config import ApiSection, AppConfig, config_to_dict, example_toml, parse_config, read_api_token
from netsentinel.config.loader import token_problem
from netsentinel.core.errors import ConfigError

NS = 1_000_000_000


# ---------------------------------------------------------------- 認証
def test_new_tokens_are_long_unique_and_valid() -> None:
    tokens = {new_token() for _ in range(200)}
    assert len(tokens) == 200
    assert all(len(t) >= 43 and token_problem(t) is None for t in tokens)


def test_token_auth_accepts_only_the_exact_token() -> None:
    a = TokenAuth(TOKEN)
    assert a.verify(TOKEN)
    for bad in (None, "", TOKEN[:-1], TOKEN + "x", TOKEN.upper(), " " + TOKEN, TOKEN + "\n", "Bearer " + TOKEN):
        assert not a.verify(bad), bad


def test_token_auth_never_compares_with_plain_equality(monkeypatch) -> None:
    """照合は hmac.compare_digest(時間が値に依らない)。"""
    import hmac

    calls = []
    real = hmac.compare_digest
    monkeypatch.setattr("netsentinel.api.auth.hmac.compare_digest", lambda a, b: calls.append(1) or real(a, b))
    TokenAuth(TOKEN).verify("zzz")
    assert calls == [1]


@pytest.mark.parametrize("header,expected", [
    (f"Bearer {TOKEN}", TOKEN), (f"bearer {TOKEN}", TOKEN), (f"BEARER {TOKEN}", TOKEN),
    (None, None), ("", None), ("Bearer", None), ("Bearer ", None), (f"Bearer  {TOKEN}", None), (f"Basic {TOKEN}", None),
    (f"Bearer {TOKEN} extra", None), (f" Bearer {TOKEN}", None), (f"Bearer {TOKEN}\r\nX: y", None), ("Bearer " + "a" * 513, None),
    ("Bearer a\x00b", None), ("Bearer é", None),
])
def test_bearer_parsing(header, expected) -> None:
    assert bearer_token(header) == expected


def test_write_token_file_is_0600_exclusive_and_does_not_follow_symlinks(tmp_path) -> None:
    p = tmp_path / "tok"
    write_token_file(str(p), TOKEN)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600 and p.read_text() == TOKEN + "\n"
    with pytest.raises(FileExistsError):
        write_token_file(str(p), "other")  # 上書きしない
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "target")
    with pytest.raises(OSError):
        write_token_file(str(link), TOKEN)  # リンクの先に書かない
    assert not (tmp_path / "target").exists()


# ---------------------------------------------------------------- Host / Origin
def test_guard_hosts_and_origins() -> None:
    g = Guard("127.0.0.1", 8765, ["https://dash.example"])
    for h in ("127.0.0.1:8765", "localhost:8765", "[::1]:8765", "LOCALHOST:8765"):
        assert g.host_ok(h), h
    for h in (None, "", "127.0.0.1", "127.0.0.1:8766", "evil.com", "evil.com:8765", "localhost.evil.com:8765", "127.0.0.1:8765.evil.com",
              "127.0.0.1:8765 ", "0.0.0.0:8765", "[::1]", "127.0.0.2:8765"):
        assert not g.host_ok(h), h
    assert g.origin_ok(None)  # ブラウザ以外
    for o in ("http://127.0.0.1:8765", "http://localhost:8765", "http://[::1]:8765", "HTTP://LOCALHOST:8765", "https://dash.example"):
        assert g.origin_ok(o), o
    for o in ("null", "", "http://evil.com", "http://127.0.0.1:8766", "https://127.0.0.1:8765", "http://127.0.0.1:8765/", "http://localhost",
              "http://127.0.0.1:8765.evil.com", "https://dash.example:8443"):
        assert not g.origin_ok(o), o


def test_guard_follows_the_bound_address() -> None:
    g = Guard("127.0.0.2", 9000)
    assert g.host_ok("127.0.0.2:9000") and g.origin_ok("http://127.0.0.2:9000")
    g6 = Guard("::1", 9000)
    assert g6.host_ok("[::1]:9000")


# ---------------------------------------------------------------- クエリ
def test_parse_query_basics() -> None:
    spec = {"n": p_int(1, 10), "addr": p_ip, "t": p_time(1000 * NS)}
    assert parse_query("", spec) == {}
    assert parse_query("n=5&addr=2001:db8::1&t=90s", spec) == {"n": 5, "addr": "2001:db8::1", "t": 910 * NS}
    assert parse_query("addr=2001%3Adb8%3A%3A0001", spec)["addr"] == "2001:db8::1"  # 正規化する


@pytest.mark.parametrize("raw", [
    "n=0", "n=11", "n=-1", "n=1.5", "n=", "n=abc", "n=" + "9" * 30, "n=١٢", "n=5&n=6", "unknown=1", "n", "n=5&", "&n=5",
    "addr=999.1.1.1", "addr=", "addr=1.1.1.1/8", "t=" + "x" * 100, "t=notatime", "n=%ff", "n=%zz", "%00=1", "&".join(f"n{i}=1" for i in range(20)),
])
def test_parse_query_rejects_bad_input(raw) -> None:
    with pytest.raises(ApiHttpError) as ei:
        parse_query(raw, {"n": p_int(1, 10), "addr": p_ip, "t": p_time(0)})
    assert ei.value.status in (400, 414)


def test_parse_query_length_limit() -> None:
    with pytest.raises(ApiHttpError) as ei:
        parse_query("n=" + "1" * 2000, {"n": p_int(1, 10)})
    assert ei.value.status == 414


# ---------------------------------------------------------------- 設定
def test_api_section_defaults_are_safe() -> None:
    c = ApiSection()
    assert c.enabled is False and c.host == "127.0.0.1" and AppConfig().api == c


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.5", "localhost", "example.com", "", "10.0.0.1", "::ffff:127.0.0.1", "127.0.0.1 ", "8.8.8.8"])
def test_only_loopback_addresses_are_accepted(host) -> None:
    with pytest.raises(ValueError, match="ループバック"):
        ApiSection(host=host)


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.2", "127.255.255.254", "::1"])
def test_loopback_addresses_are_accepted(host) -> None:
    assert ApiSection(host=host).host == host


@pytest.mark.parametrize("kw", [
    dict(port=-1), dict(port=65536), dict(max_connections=0), dict(max_ws_clients=0), dict(max_connections=4, max_ws_clients=5),
    dict(request_timeout_s=0), dict(ws_send_timeout_s=-1), dict(ws_auth_timeout_s=0), dict(ws_idle_timeout_s=0),
    dict(allowed_origins=("*",)), dict(allowed_origins=("http://a/b",)), dict(allowed_origins=("ftp://a",)), dict(allowed_origins=("http://A",)),
    dict(allowed_origins=("http://a:1:2",)), dict(token_env="", token_file=""),
])
def test_api_section_rejects_bad_values(kw) -> None:
    with pytest.raises(ValueError):
        ApiSection(**kw)


def test_api_section_accepts_good_origins() -> None:
    assert ApiSection(allowed_origins=("https://dash.example", "http://localhost:3000", "http://[::1]:3000")).allowed_origins


def test_toml_api_section_and_error_location() -> None:
    cfg = parse_config('[api]\nenabled = true\nport = 9000\nallowed_origins = ["http://localhost:3000"]\n')
    assert cfg.api.enabled and cfg.api.port == 9000 and cfg.api.allowed_origins == ("http://localhost:3000",)
    with pytest.raises(ConfigError, match=r"\[api\].*ループバック"):
        parse_config('[api]\nhost = "0.0.0.0"\n')
    with pytest.raises(ConfigError, match="未知のキー"):
        parse_config("[api]\nbind = 1\n")
    with pytest.raises(ConfigError, match="true / false"):
        parse_config('[api]\nenabled = "yes"\n')
    assert config_to_dict(AppConfig())["api"]["enabled"] is False
    assert "[api]" in example_toml()


def test_ui_setting_in_toml_dict_and_example() -> None:
    assert parse_config("[api]\nenabled = true\n").api.ui is True  # 既定は、画面も配る
    assert parse_config("[api]\nenabled = true\nui = false\n").api.ui is False
    with pytest.raises(ConfigError, match="true / false"):
        parse_config('[api]\nui = "yes"\n')
    assert config_to_dict(AppConfig())["api"]["ui"] is True
    assert "ui = true" in example_toml()
    assert parse_config(example_toml()).api == ApiSection()  # 例の設定ファイルは、既定そのもの


def test_token_problems() -> None:
    assert token_problem("x" * 31) and token_problem("x" * 32) is None
    for bad in ("a b" + "x" * 40, "é" * 40, "x" * 40 + "\n", "x" * 39 + "\x00", "x" * 39 + "\t"):
        assert token_problem(bad)


def test_read_api_token_from_env_and_file(tmp_path) -> None:
    assert read_api_token("T", "", {"T": f" {TOKEN} "}) == TOKEN
    f = tmp_path / "tok"
    f.write_text(TOKEN + "\n")
    os.chmod(f, 0o600)
    assert read_api_token("T", str(f), {}) == TOKEN
    assert read_api_token("T", str(f), {"T": "other-" * 10}) == TOKEN  # ファイルが優先
    os.chmod(f, 0o640)
    with pytest.raises(ConfigError, match="権限"):
        read_api_token("T", str(f), {})


@pytest.mark.parametrize("env", [{}, {"T": ""}, {"T": "   "}])
def test_missing_token_is_a_config_error(env) -> None:
    with pytest.raises(ConfigError, match="トークンがありません"):
        read_api_token("T", "", env)


def test_weak_token_is_a_config_error_and_the_value_is_not_in_the_message() -> None:
    weak = "secret-1234"
    with pytest.raises(ConfigError) as ei:
        read_api_token("T", "", {"T": weak})
    assert weak not in str(ei.value) and "短すぎ" in str(ei.value)


def test_token_file_errors(tmp_path) -> None:
    with pytest.raises(ConfigError, match="開けません"):
        read_api_token("T", str(tmp_path / "none"), {})
    empty = tmp_path / "e"
    empty.write_text("")
    os.chmod(empty, 0o600)
    with pytest.raises(ConfigError, match="空"):
        read_api_token("T", str(empty), {})


# ---------------------------------------------------------------- JSON
def test_dumps_is_ascii_escapes_controls_and_refuses_nan() -> None:
    out = dumps({"a": "日本語\x1b[31m‮\n", "b": "</script>"})
    assert out.isascii() and b"\x1b" not in out and b"\n" not in out and b"\\u202e" in out and b"\\u001b" in out
    import json
    assert json.loads(out)["a"] == "日本語\x1b[31m‮\n"  # 戻せる
    for bad in (float("nan"), float("inf")):
        with pytest.raises(ValueError):
            dumps({"x": bad})


# ---------------------------------------------------------------- SnapshotHub
def test_hub_is_lazy_and_builds_once_per_publish() -> None:
    hub, calls = SnapshotHub(), []
    assert hub.latest() is None and hub.age_s() is None and hub.seq == 0

    def factory():
        calls.append(1)
        return {"n": len(calls)}

    hub.publish(factory)
    hub.publish(factory)
    assert calls == []  # 誰も見ていなければ、変換しない
    a, b = hub.latest(), hub.latest()
    assert calls == [1] and a == b and a[0] == 2 and a[1] == {"n": 1}
    assert dumps({"type": "snapshot", "seq": 2, "data": {"n": 1}}) == a[2]


def test_hub_wait_newer() -> None:
    hub = SnapshotHub()
    assert hub.wait_newer(0, 0.05) is None  # まだ何も無い
    hub.publish(lambda: {"v": 1})
    seq, data = hub.wait_newer(0, 1)
    assert seq == 1 and b'"v":1' in data
    t0 = time.monotonic()
    assert hub.wait_newer(1, 0.1) is None and 0.09 <= time.monotonic() - t0 < 1  # 新しいものが無ければ、待って None
    threading.Timer(0.1, lambda: hub.publish(lambda: {"v": 2})).start()
    got = hub.wait_newer(1, 2)
    assert got is not None and got[0] == 2


def test_hub_close_wakes_waiters() -> None:
    hub = SnapshotHub()
    out = []
    t = threading.Thread(target=lambda: out.append(hub.wait_newer(0, 10)))
    t.start()
    time.sleep(0.1)
    hub.close()
    t.join(2)
    assert out == [None] and not t.is_alive()


def test_hub_keeps_the_previous_snapshot_when_conversion_fails() -> None:
    hub = SnapshotHub()
    hub.publish(lambda: {"ok": 1})
    assert hub.latest()[1] == {"ok": 1}
    hub.publish(lambda: 1 / 0)  # 変換の失敗
    assert hub.latest()[1] == {"ok": 1}  # 前のものが残る(API が止まらない)
    hub.publish(lambda: {"bad": float("nan")})  # 厳密な JSON にできない
    assert hub.latest()[1] == {"ok": 1}
    hub.publish(lambda: {"ok": 2})
    assert hub.latest()[1] == {"ok": 2}


def test_hub_age_uses_the_clock() -> None:
    now = [100.0]
    hub = SnapshotHub(clock=lambda: now[0])
    hub.publish(lambda: {})
    now[0] = 103.5
    assert hub.age_s() == 3.5


def test_hub_only_the_latest_is_delivered_to_a_slow_reader() -> None:
    hub = SnapshotHub()
    for i in range(1, 50):
        hub.publish(lambda i=i: {"i": i})
    seq, data = hub.wait_newer(0, 1)
    assert seq == 49 and b'"i":49' in data  # 古いものを順に溜めない


# ---------------------------------------------------------------- 変異テストで見つかった穴
def test_token_auth_with_an_empty_token_still_refuses_none() -> None:
    assert TokenAuth("").verify(None) is False  # 「提示なし」は、トークンが何であっても通さない


def test_query_field_count_limit_and_non_ascii_digits() -> None:
    spec = {f"k{i}": p_int(0, 9) for i in range(20)}
    assert len(parse_query("&".join(f"k{i}=1" for i in range(16)), spec)) == 16
    with pytest.raises(ApiHttpError):
        parse_query("&".join(f"k{i}=1" for i in range(17)), spec)  # 17 個: 多すぎる
    with pytest.raises(ApiHttpError):
        parse_query("n=٥", {"n": p_int(1, 10)})  # アラビア・インド数字(isdigit は真・int() も読める)は受け付けない
    with pytest.raises(ApiHttpError):
        parse_query("n=５", {"n": p_int(1, 10)})  # 全角の 5


def test_time_parameter_length_limit() -> None:
    assert p_time(1000 * NS)("0" * 60) == 0
    with pytest.raises(ValueError):
        p_time(1000 * NS)("0" * 70)  # 数としては読めるが、長すぎる


def test_hub_does_not_resend_a_stale_snapshot_when_conversion_fails() -> None:
    hub = SnapshotHub()
    hub.publish(lambda: {"v": 1})
    seq, _ = hub.wait_newer(0, 1)
    hub.publish(lambda: 1 / 0)  # 2 番目は変換できない
    assert hub.wait_newer(seq, 0.2) is None  # 1 番目をもう一度送らない(重複を送らない)
