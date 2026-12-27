"""ダッシュボード(静的ファイル)の配信と、その防御。実際のソケットを通す。"""

from __future__ import annotations

import hashlib
import re
from importlib import resources

import pytest
from api_helpers import Api

from netsentinel.api.ui import _FILES, CSP, SECURITY_HEADERS, UiAssets

# 期待値は、実装(ui.py)から借りずに、ここに書く(借りると、実装から消しても検査も一緒に消えてしまう)
HTML = "text/html; charset=utf-8"
JS = "text/javascript; charset=utf-8"
EXPECTED_TYPES = {
    "/": HTML, "/index.html": HTML, "/static/style.css": "text/css; charset=utf-8", "/static/favicon.svg": "image/svg+xml",
    **{f"/static/{n}.js": JS for n in ("app", "util", "client", "charts", "live", "alerts", "hosts", "tls", "response", "history", "flows")},
}
EXPECTED_HEADERS = {
    "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "cross-origin-resource-policy": "same-origin",
    "cross-origin-opener-policy": "same-origin", "x-frame-options": "DENY",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",  # Chromium が知らない項目を入れない(警告になる)
}
from netsentinel.config import ApiSection

STATIC = resources.files("netsentinel.api") / "static"


@pytest.fixture(scope="module")
def api():
    with Api() as a:
        yield a


def test_every_listed_file_exists_and_nothing_else_is_in_the_directory() -> None:
    on_disk = {p.name for p in STATIC.iterdir()}
    assert on_disk == {name for name, _ in _FILES.values()}  # 配らないファイルが紛れていない / 配るファイルが欠けていない


def test_the_served_set_and_types_are_exactly_the_expected_ones() -> None:
    assert {k: v[1] for k, v in _FILES.items()} == EXPECTED_TYPES
    assert {k.lower(): v for k, v in SECURITY_HEADERS} == EXPECTED_HEADERS


@pytest.mark.parametrize("path", sorted(EXPECTED_TYPES))
def test_assets_are_served_without_a_token_with_exact_bytes_and_type(api, path) -> None:
    name, _ = _FILES[path]
    ctype = EXPECTED_TYPES[path]
    r = api.get(path, auth=False)
    assert r.status == 200
    assert r.body == (STATIC / name).read_bytes()
    assert r.headers["content-type"] == ctype
    assert r.headers["content-length"] == str(len(r.body))
    assert r.headers["etag"] == '"' + hashlib.sha256(r.body).hexdigest()[:16] + '"'
    assert r.headers["cache-control"] == "no-cache"
    for k, v in EXPECTED_HEADERS.items():
        assert r.headers[k] == v


def test_html_carries_the_csp_and_other_files_do_not(api) -> None:
    html = api.get("/", auth=False)
    assert html.headers["content-security-policy"] == CSP
    assert api.get("/static/app.js", auth=False).headers.get("content-security-policy") is None


def test_csp_forbids_inline_eval_foreign_origins_and_untrusted_types() -> None:
    d = dict(part.strip().split(" ", 1) for part in CSP.split(";") if part.strip())
    assert d["default-src"] == "'none'"
    for key in ("script-src", "style-src", "connect-src", "img-src"):
        assert d[key] == "'self'"  # 'unsafe-inline' / 'unsafe-eval' / http: / * が無い
    assert d["base-uri"] == "'none'" and d["form-action"] == "'none'" and d["frame-ancestors"] == "'none'"
    assert d["require-trusted-types-for"] == "'script'" and d["trusted-types"] == "'none'"
    assert "unsafe" not in CSP and "*" not in CSP and "http" not in CSP


def test_index_and_slash_are_the_same_page(api) -> None:
    assert api.get("/", auth=False).body == api.get("/index.html", auth=False).body


def test_etag_gives_304_without_a_body_and_keeps_the_security_headers(api) -> None:
    first = api.get("/static/app.js", auth=False)
    r = api.get("/static/app.js", {"If-None-Match": first.headers["etag"]}, auth=False)
    assert r.status == 304 and r.body == b""
    assert r.headers["etag"] == first.headers["etag"] and r.headers["x-content-type-options"] == "nosniff"
    assert api.get("/static/app.js", {"If-None-Match": '"other"'}, auth=False).status == 200
    html = api.get("/", {"If-None-Match": api.get("/", auth=False).headers["etag"]}, auth=False)
    assert html.status == 304 and "content-security-policy" in html.headers


@pytest.mark.parametrize("path", [
    "/static/../pyproject.toml", "/static/%2e%2e/x", "/static/..%2fui.py", "/static/%2e%2e%2fui.py", "/static/", "/static", "/static/nope.js",
    "/static/app.js/", "/static/app.js/x", "/static/APP.JS", "/static/app.js%00", "/static/app.js%00.css", "/static//app.js",
    "/static/ui.py", "/static/__init__.py", "/ui.py", "/index.htm", "/app.js", "/static\\app.js", "/static/app.js;x", "/static/.", "/static/%2e",
])
def test_only_listed_paths_are_served_everything_else_needs_a_token(api, path) -> None:
    r = api.get(path, auth=False)
    assert r.status in (400, 401, 404) and b"<html" not in r.body and b"import " not in r.body


def test_query_string_does_not_change_the_asset(api) -> None:
    assert api.get("/static/app.js?x=1", auth=False).body == (STATIC / "app.js").read_bytes()


@pytest.mark.parametrize("method", ["HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"])
def test_assets_are_get_only(api, method) -> None:
    r = api.get("/", auth=False, method=method)
    assert r.status in (400, 405, 501) and b"<html" not in r.body


def test_assets_with_a_body_are_rejected(api) -> None:
    r = api.get("/", auth=False, method="GET", body=b"x=1")
    assert r.status >= 400


@pytest.mark.parametrize("host", ["evil.example", "evil.example:80", "127.0.0.1.evil.example", "10.0.0.1"])
def test_wrong_host_does_not_get_the_page(api, host) -> None:
    r = api.get("/", {"Host": host}, auth=False)
    assert r.status == 403 and b"<html" not in r.body


def test_foreign_origin_does_not_get_the_page_or_scripts(api) -> None:
    for path in ("/", "/static/app.js"):
        r = api.get(path, {"Origin": "http://evil.example"}, auth=False)
        assert r.status == 403 and r.body.count(b"import") == 0


def test_same_origin_requests_for_scripts_are_allowed(api) -> None:
    r = api.get("/static/app.js", {"Origin": api.origin}, auth=False)
    assert r.status == 200


def test_no_cors_headers_on_assets(api) -> None:
    r = api.get("/static/app.js", {"Origin": api.origin}, auth=False)
    assert not [k for k in r.headers if k.startswith("access-control-")]


def test_ui_false_serves_nothing_but_the_api_still_works() -> None:
    with Api(ui=False) as a:
        for path in sorted(_FILES):
            assert a.get(path, auth=False).status == 401  # 以前と同じ(存在を教えない)
            assert a.get(path).status == 404
        assert a.get("/healthz", auth=False).status == 200


def test_api_routes_still_need_the_token_with_the_ui_on(api) -> None:
    assert api.get("/api/v1/status", auth=False).status == 401


def test_assets_are_loaded_once_not_per_request(api, monkeypatch) -> None:
    calls = []
    real = UiAssets.load
    monkeypatch.setattr(UiAssets, "load", classmethod(lambda cls: calls.append(1) or real()))
    for _ in range(5):
        api.get("/", auth=False)
    assert calls == []


def test_ui_is_on_by_default_and_is_part_of_the_config() -> None:
    assert ApiSection().ui is True
    assert ApiSection(ui=False).ui is False


def test_index_is_an_html5_page_that_loads_only_own_files() -> None:
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert html.startswith("<!doctype html>") and '<html lang="ja">' in html
    refs = re.findall(r'(?:src|href)="([^"#]*)"', html)
    assert refs and all(r.startswith("/static/") for r in refs), refs
    for r in refs:
        assert r in _FILES, r  # 参照しているものは、すべて配られる
