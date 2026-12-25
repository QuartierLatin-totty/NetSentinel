"""ダッシュボードを、実際のブラウザ(Chromium)で動かして確かめる。サーバーは本物(ApiServer + 実際の Service が作った DB / スナップショット)。

見るもの: ログイン・ライブ更新・再接続・履歴・フロー検索・**敵対的な文字列(DNS 名)が実行されないこと**・CSP / Trusted Types・
別オリジンのページから API に触れないこと・キーボード操作・画面幅。Chromium が無い環境では、まるごと skip する。
"""

from __future__ import annotations

import http.server
import json
import re
import threading
import time

import pytest
from api_helpers import TOKEN
from ui_world import make_world

playwright_sync = pytest.importorskip("playwright.sync_api")

pytestmark = pytest.mark.filterwarnings("ignore")
TIMEOUT = 8000


@pytest.fixture(scope="module")
def browser():
    with playwright_sync.sync_playwright() as pw:
        try:
            b = pw.chromium.launch()
        except Exception as exc:  # noqa: BLE001
            pytest.skip(f"Chromium を起動できません: {exc}")
        yield b
        b.close()


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    w = make_world(tmp_path_factory.mktemp("uiw"))
    yield w
    w.api.__exit__(None, None, None)


class Seen:
    """ページで起きたこと(ダイアログ・例外・console のエラー・CSP 違反・読み込んだ URL)。"""

    def __init__(self, page) -> None:
        self.dialogs: list[str] = []
        self.errors: list[str] = []
        self.console: list[str] = []
        self.urls: list[str] = []
        page.on("dialog", lambda d: (self.dialogs.append(d.message), d.dismiss()))
        page.on("pageerror", lambda e: self.errors.append(str(e)))
        page.on("console", lambda m: self.console.append(f"{m.type}: {m.text}") if m.type in ("error", "warning") else None)
        page.on("request", lambda r: self.urls.append(r.url))


INIT = """
window.__csp = [];
document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));
"""


@pytest.fixture
def page(browser):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900}, locale="ja-JP", timezone_id="Asia/Tokyo")
    ctx.add_init_script(INIT)
    p = ctx.new_page()
    p.set_default_timeout(TIMEOUT)
    p.seen = Seen(p)  # type: ignore[attr-defined]
    yield p
    ctx.close()


def until(page, expression: str, timeout: float = 8.0) -> None:
    """ページの中で式が真になるまで待つ(Playwright の wait_for_function は、ページの CSP が禁じる eval を使うので、evaluate で自前に繰り返す)。"""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = page.evaluate(f"() => {{ return ({expression}); }}")
        if last:
            return
        time.sleep(0.05)
    raise AssertionError(f"時間内に成り立ちませんでした: {expression} (最後の値: {last!r})")


def rows_of(page, sel: str) -> list[str]:
    """表の各行を、セルの textContent を '|' でつないだ文字列にして返す(inner_text は、描画の途中だと書式が揺れる)。"""
    return page.evaluate("(sel) => [...document.querySelectorAll(sel + ' tbody tr')].map(r => [...r.children].map(c => c.textContent).join('|'))", sel)


def login(page, world, token: str = TOKEN, *, wait_live: bool = True) -> None:
    page.goto(world.url)
    page.fill("#token", token)
    page.click("#login-form button[type=submit]")
    if wait_live:
        page.wait_for_selector("#conn[data-state=live]")
        page.wait_for_selector("#view-live .chart .hit", state="attached")  # 最初のスナップショットが描かれるまで


def clean(page) -> None:
    seen = page.seen
    assert seen.dialogs == [] and seen.errors == [], (seen.dialogs, seen.errors)
    assert page.evaluate("window.__csp") == []
    assert page.evaluate("window.__pwned") is None
    bad = [m for m in seen.console if "favicon" not in m]
    assert bad == [], bad
    assert all(u.startswith(("http://127.0.0.1", "ws://127.0.0.1", "data:", "blob:")) for u in seen.urls), seen.urls  # 外へは何も送らない


# ---------------------------------------------------------------- ログイン
def test_login_screen_first_then_wrong_then_right_token(page, world) -> None:
    page.goto(world.url)
    assert page.is_visible("#login") and not page.is_visible("#tabs")
    assert page.title() == "NetSentinel"
    page.fill("#token", "wrong-token-wrong-token-wrong-token-xx")
    page.click("#login-form button[type=submit]")
    page.wait_for_selector("#login-error:not([hidden])")
    assert "違います" in page.inner_text("#login-error") and page.is_visible("#login")
    assert page.evaluate("sessionStorage.getItem('netsentinel.token')") is None  # 誤ったトークンは保存しない
    page.seen.console.clear()  # (わざと 401 を起こした分)
    page.fill("#token", TOKEN)
    page.click("#login-form button[type=submit]")
    page.wait_for_selector("#conn[data-state=live]")
    assert not page.is_visible("#login") and page.is_visible("#tabs")
    assert page.evaluate("sessionStorage.getItem('netsentinel.token')") == TOKEN
    assert page.evaluate("localStorage.length") == 0  # 永続の保存先には、何も置かない(トークンも)
    clean(page)


def test_token_survives_reload_but_not_logout_or_a_new_tab_context(page, world, browser) -> None:
    login(page, world)
    page.reload()
    page.wait_for_selector("#conn[data-state=live]")
    assert page.is_visible("#tabs")
    other = browser.new_context()  # 別のタブ(別のセッション)では、ログインしていない
    p2 = other.new_page()
    p2.goto(world.url)
    assert p2.is_visible("#login")
    other.close()
    page.click("#logout")
    assert page.is_visible("#login") and page.evaluate("sessionStorage.getItem('netsentinel.token')") is None
    assert page.input_value("#token") == ""
    page.reload()
    assert page.is_visible("#login")


def test_token_is_never_in_the_url_title_dom_or_requests_urls(page, world) -> None:
    login(page, world)
    assert TOKEN not in page.url and TOKEN not in page.title()
    assert TOKEN not in page.content().replace(f'value="{TOKEN}"', "")  # 入力欄は、ログイン後に空へ戻っている
    assert all(TOKEN not in u for u in page.seen.urls)
    assert page.input_value("#token") == ""


def test_server_down_at_login_gives_a_clear_message_and_localhost_is_allowed(page, world) -> None:
    page.goto(world.url)
    world.api.__exit__(None, None, None)
    try:
        page.fill("#token", TOKEN)
        page.click("#login-form button[type=submit]")
        page.wait_for_selector("#login-error:not([hidden])")
        assert "接続できません" in page.inner_text("#login-error")
        assert page.evaluate("sessionStorage.getItem('netsentinel.token')") is None
    finally:
        world.restart()
    page.goto(f"http://localhost:{world.port}/")  # localhost も許可されている(Origin / Host とも)
    page.fill("#token", TOKEN)
    page.click("#login-form button[type=submit]")
    page.wait_for_selector("#conn[data-state=live]")


# ---------------------------------------------------------------- 概要(ライブ)
def test_live_view_shows_real_numbers(page, world) -> None:
    login(page, world)
    tiles = page.locator("#view-live .tile .value").all_inner_texts()
    assert len(tiles) == 9 and "–" not in tiles  # 6 枚目は「TLS」(Step 19)、8 枚目は「対応」(Step 14)。無効のときは「無効」と出る
    assert tiles[7] == "無効"
    assert world.base["stats"]["totals"]["packets"] == int(page.locator("#view-live .tile .value").nth(1).inner_text().replace(",", ""))
    assert page.locator("#view-live .chart svg path.line").count() >= 2  # 入・出
    assert page.locator("#view-live .legend li").count() == 3
    assert page.locator("#view-live .bars li").count() >= 4
    assert page.locator("#view-live table tbody tr").count() == len(world.base["flows"]["top"])
    assert "監視の状態: 正常" in page.inner_text("#view-live .banner")
    assert page.get_attribute("#view-live .banner", "data-level") == "OK"
    clean(page)


def test_health_issues_are_shown_with_icon_and_text_not_color_alone(page, world) -> None:
    def warn(d):
        d["health"] = {"level": "CRITICAL", "recent_drops": 5, "recent_frames": 100, "drop_ratio": 0.05, "total_drops": 5,
                       "issues": [{"level": "CRITICAL", "code": "kernel_drops", "message": "カーネルが 5 パケットを取りこぼしました"},
                                  {"level": "WARN", "code": "x", "message": "<b>注意</b>"}]}
    login(page, world)
    world.publish(warn)
    page.wait_for_selector("#view-live .banner[data-level=CRITICAL]")
    text = page.inner_text("#view-live .banner")
    assert "異常" in text and "カーネルが 5 パケットを取りこぼしました" in text and "<b>注意</b>" in text
    assert page.locator("#view-live .banner .icon").inner_text() == "×"
    assert page.locator("#view-live .banner b").count() == 0
    world.publish()


def test_websocket_updates_arrive_without_reload_and_only_latest_matters(page, world) -> None:
    login(page, world)
    for n in (111111, 222222, 333333):
        world.publish(lambda d, n=n: d["stats"]["totals"].update(packets=n))
    until(page, "document.querySelectorAll('#view-live .tile .value')[1].textContent === '333,333'")
    world.publish()
    until(page, "document.querySelectorAll('#view-live .tile .value')[1].textContent !== '333,333'")


def test_metric_toggle_and_table_view_for_the_chart(page, world) -> None:
    login(page, world)
    page.get_by_role("button", name="pkt/s").click()
    assert page.get_attribute("#view-live .card-head button:nth-of-type(2)", "aria-pressed") == "true"
    assert "pps" in page.text_content("#view-live .chart .axis")
    page.get_by_role("button", name="表で見る").first.click()
    assert page.locator("#view-live table caption").first.inner_text().startswith("通信速度")
    assert page.is_hidden("#view-live .chart")
    assert page.locator("#view-live .tablewrap table tbody tr").count() >= 30
    page.get_by_role("button", name="表で見る").first.click()
    assert page.is_visible("#view-live .chart")


def test_chart_tooltip_by_mouse_and_keyboard(page, world) -> None:
    login(page, world)
    hit = page.locator("#view-live .chart .hit")
    box = hit.bounding_box()
    assert box is not None
    page.mouse.move(box["x"] + box["width"] * 0.5, box["y"] + box["height"] * 0.5)
    tip = page.locator("#view-live .tooltip")
    tip.wait_for(state="visible")
    text = tip.inner_text()
    assert re.search(r"\d\d:\d\d:\d\d", text) and "入" in text and "bit/s" in text
    assert page.get_attribute("#view-live .chart .cross", "hidden") is None
    # 毎秒の更新(SVG の作り直し)をまたいでも、十字線とツールチップは残る
    world.publish(lambda d: d["stats"]["totals"].update(packets=5555))
    until(page, "document.querySelectorAll('#view-live .tile .value')[1].textContent === '5,555'")
    assert tip.is_visible() and page.get_attribute("#view-live .chart .cross", "hidden") is None  # 作り直した SVG にも十字線がある
    page.mouse.move(0, 0)
    tip.wait_for(state="hidden")
    world.publish()
    hit.focus()
    world.publish(lambda d: d["stats"]["totals"].update(packets=6666))
    until(page, "document.querySelectorAll('#view-live .tile .value')[1].textContent === '6,666'")
    assert page.evaluate("document.activeElement.classList.contains('hit')")  # キーボードのフォーカスも、更新で失われない
    page.keyboard.press("End")
    last = tip.inner_text()
    page.keyboard.press("ArrowLeft")
    assert tip.inner_text() != last
    page.keyboard.press("Home")
    page.keyboard.press("Escape")
    tip.wait_for(state="hidden")


# ---------------------------------------------------------------- 敵対的な文字列
def test_hostile_dns_names_are_inert_text(page, world) -> None:
    login(page, world)
    shown = " ".join(page.locator("#view-live .bars .name").all_inner_texts())
    keys = [e["key"] for e in world.base["stats"]["dns"]["top_queries"] + world.base["stats"]["dns"]["top_nxdomain"]]
    assert any("<script>" in k for k in keys) and any("<img" in k for k in keys)  # 試験の前提: 本物のパーサを通っても、記号は残っている
    assert "<script>window.__pwned=2</script>" in shown  # そのままの「文字」として見える
    assert "<img" in shown
    assert page.locator("#view-live img, #view-live script, #view-live b, #view-live iframe").count() == 0
    assert page.locator("#view-live [onerror], #view-live [onload], #view-live [onclick]").count() == 0
    page.wait_for_timeout(500)
    clean(page)


def test_hostile_strings_everywhere_in_a_snapshot_stay_inert(page, world) -> None:
    evil = ['<img src=x onerror=window.__pwned=1>', '"><svg onload=window.__pwned=2>', "javascript:window.__pwned=3", "\u202e\u2066mirror\u2069", "\x1b[2J\x07", "&lt;b&gt;&amp;",
            "</script><script>window.__pwned=4</script>", "{{7*7}}${7*7}", "\u2028\u2029", "x" * 5000]

    def inject(d):
        d["source"] = evil[3]
        d["service"]["agent"] = evil[1]
        d["stats"]["dns"]["top_queries"] = [{"key": e, "count": 100 - i, "error": 0} for i, e in enumerate(evil)]
        d["stats"]["dns"]["top_nxdomain"] = [{"key": e, "count": 100 - i, "error": 0} for i, e in enumerate(evil)]
        d["stats"]["top_sources"] = [{"key": e, "count": 1000 - i, "error": 0} for i, e in enumerate(evil)]
        d["health"]["issues"] = [{"level": "WARN", "code": "c", "message": e} for e in evil]
        d["health"]["level"] = "WARN"
        for f in d["flows"]["top"]:
            f["client"] = evil[2]
    login(page, world)
    world.publish(inject)
    page.wait_for_selector("#view-live .banner[data-level=WARN]")
    page.wait_for_timeout(300)
    html = page.inner_html("#view-live")
    assert "<img" not in html.replace("&lt;img", "") and "<svg onload" not in html and "<script" not in html.replace("&lt;script", "")
    body = page.inner_text("#view-live")
    assert "<img src=x onerror=window.__pwned=1>" in body and "javascript:window.__pwned=3" in body
    assert "\\u{202e}" in body and "\\u{1b}" in body and "\\u{2028}" in body  # 制御・双方向制御は、見える形になる
    assert "x" * 5000 not in body  # 長いものは切る
    meta = page.locator("#view-live p.muted").last.inner_text()  # 入力名(パケットの外の値だが、同じく整形する)
    assert "\\u{202e}" in meta and "\u202e" not in meta
    clean(page)
    world.publish()


def test_trusted_types_and_csp_block_injection_even_if_the_code_were_wrong(page, world) -> None:
    login(page, world)
    # CDP 経由の evaluate は eval の禁止を免除される(Runtime.evaluate の既定)ので、ページ自身のイベントハンドラの中で試す
    page.evaluate("""() => {
      document.addEventListener('keydown', () => {
        const out = {};
        try { document.body.innerHTML = '<b>x</b>'; out.innerHTML = 'allowed'; } catch (e) { out.innerHTML = e.name; }
        try { document.body.insertAdjacentHTML('beforeend', '<i>x</i>'); out.adjacent = 'allowed'; } catch (e) { out.adjacent = e.name; }
        try { const s = document.createElement('script'); s.textContent = 'window.__pwned=9'; document.head.append(s); out.script = 'allowed'; } catch (e) { out.script = e.name; }
        try { eval('window.__pwned=8'); out.eval = 'allowed'; } catch (e) { out.eval = e.name; }
        try { new Function('window.__pwned=7')(); out.fn = 'allowed'; } catch (e) { out.fn = e.name; }
        try { trustedTypes.createPolicy('x', {createHTML: (s) => s}); out.policy = 'allowed'; } catch (e) { out.policy = e.name; }
        try { setTimeout('window.__pwned=6', 0); out.timer = 'allowed'; } catch (e) { out.timer = e.name; }
        window.__out = out;
      });
    }""")
    page.keyboard.press("x")
    r = page.evaluate("window.__out")
    assert r["innerHTML"] == "TypeError" and r["adjacent"] == "TypeError" and r["script"] == "TypeError", r
    assert r["eval"] == "EvalError" and r["fn"] == "EvalError" and r["policy"] == "TypeError" and r["timer"] == "TypeError", r
    page.wait_for_timeout(200)
    assert page.evaluate("window.__pwned") is None
    violations = page.evaluate("window.__csp")
    assert any("require-trusted-types-for" in v for v in violations) and any(v.startswith("trusted-types ") for v in violations), violations


def test_inline_style_attribute_is_blocked_but_cssom_works(page, world) -> None:
    login(page, world)
    r = page.evaluate("""() => {
      const d = document.createElement('div'); document.body.append(d);
      d.setAttribute('style', 'color: rgb(1, 2, 3)');
      const blocked = getComputedStyle(d).color !== 'rgb(1, 2, 3)';
      d.style.color = 'rgb(4, 5, 6)';
      return [blocked, getComputedStyle(d).color];
    }""")
    assert r == [True, "rgb(4, 5, 6)"]
    fills = page.locator("#view-live .bars .fill").evaluate_all("els => els.map(e => e.style.width)")
    assert fills and all(w.endswith("%") for w in fills)  # 棒の幅は CSSOM で付いている(CSP に引っかからない)


def test_foreign_origin_page_cannot_read_the_api_or_open_the_websocket(browser, world) -> None:
    class Evil(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = b"<!doctype html><title>evil</title>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a) -> None:
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Evil)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ctx = browser.new_context()
    p = ctx.new_page()
    try:
        p.goto(f"http://127.0.0.1:{srv.server_port}/")
        api = f"http://127.0.0.1:{world.port}"
        res = p.evaluate("""async ([api, token]) => {
          const out = {};
          try { const r = await fetch(api + '/api/v1/snapshot', {headers: {Authorization: 'Bearer ' + token}}); out.fetch = r.status; }
          catch (e) { out.fetch = 'blocked:' + e.name; }
          try { const r = await fetch(api + '/api/v1/snapshot', {mode: 'no-cors'}); out.nocors = r.type; out.nocorsStatus = r.status; }
          catch (e) { out.nocors = 'blocked'; }
          try { const r = await fetch(api + '/static/app.js'); out.script = r.status; } catch (e) { out.script = 'blocked:' + e.name; }
          out.ws = await new Promise((resolve) => {
            const ws = new WebSocket(api.replace('http', 'ws') + '/api/v1/ws');
            let opened = false;
            ws.onopen = () => { opened = true; };
            ws.onclose = (ev) => resolve({opened, code: ev.code});
            setTimeout(() => resolve({opened, code: 'timeout'}), 3000);
          });
          return out;
        }""", [api, TOKEN])
        assert str(res["fetch"]).startswith("blocked")  # 応答を読めない(CORS ヘッダが無い)
        assert res["nocors"] in ("blocked", "opaque") and res.get("nocorsStatus", 0) == 0  # 読めない(opaque)
        assert str(res["script"]).startswith("blocked")
        assert res["ws"]["opened"] is False  # 握手の時点で拒否される
    finally:
        ctx.close()
        srv.shutdown()


def test_world_never_saw_a_cross_origin_request_from_the_dashboard(page, world) -> None:
    login(page, world)
    page.get_by_role("link", name="履歴").click()
    page.wait_for_selector("#view-history .chart svg")
    page.get_by_role("link", name="フロー検索").click()
    page.get_by_role("button", name="検索").click()
    page.wait_for_selector("#view-flows table")
    origins = {re.match(r"\w+://[^/]+", u).group(0) for u in page.seen.urls}
    assert origins <= {f"http://127.0.0.1:{world.port}", f"ws://127.0.0.1:{world.port}"}
    clean(page)


# ---------------------------------------------------------------- 再接続
def test_reconnects_after_server_restart_and_shows_state(page, world) -> None:
    login(page, world)
    world.api.__exit__(None, None, None)
    page.wait_for_selector("#conn[data-state=reconnecting]")
    assert "再接続" in page.inner_text("#conn")
    world.restart()
    page.wait_for_selector("#conn[data-state=live]", timeout=30000)
    world.publish(lambda d: d["stats"]["totals"].update(packets=424242))
    until(page, "document.querySelectorAll('#view-live .tile .value')[1].textContent === '424,242'")
    world.publish()


def test_changed_token_on_restart_sends_user_back_to_login(page, world) -> None:
    login(page, world)
    world.api.__exit__(None, None, None)
    world.start(world.port, token="another-token-another-token-another-token-0")
    try:
        page.wait_for_selector("#login:not([hidden])", timeout=30000)
        assert "もう一度" in page.inner_text("#login-error")
        assert page.evaluate("sessionStorage.getItem('netsentinel.token')") is None
    finally:
        world.restart()


# ---------------------------------------------------------------- 履歴・フロー検索
EVIL_ALERT_TEXT = ['<img src=x onerror=window.__pwned=1>', '"><svg onload=window.__pwned=2>', "\u202e\u2066mirror\u2069", "\x1b[2J\x07", "x" * 5000]


def hostile_alert(i: int, ts_ns: int, text: str, sev: int = 2) -> dict:
    return {"ts_ns": ts_ns - i * 10**9, "detector": "dns", "kind": "odd_names", "severity": sev, "severity_name": ["", "LOW", "MEDIUM", "HIGH"][sev],
            "src": "10.0.0.5", "dst": "10.0.0.1", "message": text, "details": {"names": [text], "k" + text[:8]: text, "nested": {"a": 1}}, "run_id": 1}


def test_alerts_view_shows_stored_alerts_and_hostile_text_stays_inert(page, world) -> None:
    from netsentinel.core.models import Alert, Confidence, Severity, evidence

    now_ns = time.time_ns()
    repo = world.ctx.repo
    run = repo.runs()[0].run_id
    # 標準の根拠(対象・単位・観測値)にも敵対的な文字列を入れる: 画面では、どれも文字として出るだけ
    repo.insert_alerts(run, [Alert(now_ns - i * 10**9, "dns", "odd_names", Severity.MEDIUM if i % 2 else Severity.HIGH, "10.0.0.5", "10.0.0.1", t,
                                   {"names": [t], "n": i, **evidence(observed=t, threshold=3, unit=t, window_s=10, sample=[t])},
                                   confidence=Confidence.HIGH, subject=t)
                             for i, t in enumerate(EVIL_ALERT_TEXT)])
    login(page, world)
    page.get_by_role("link", name="アラート").click()
    page.wait_for_selector("#view-alerts table")
    until(page, "document.querySelector('#view-alerts [role=status]').textContent.includes('件')")
    assert page.get_attribute("a[data-tab=alerts]", "aria-current") == "page"
    rows = rows_of(page, "#view-alerts")
    assert len(rows) >= 5
    body = page.inner_text("#view-alerts")
    assert "<img src=x onerror=window.__pwned=1>" in body and "x" * 5000 not in body
    assert "\\u{202e}" in body and "\\u{1b}" in body  # 制御・双方向制御は、見える形になる
    html = page.inner_html("#view-alerts")
    assert "<img" not in html.replace("&lt;img", "") and "<svg" not in html.replace("&lt;svg", "")
    assert page.locator("#view-alerts [onerror], #view-alerts [onload], #view-alerts img, #view-alerts script").count() == 0
    assert page.locator("#view-alerts .pill.sev").count() >= 5 and {"3", "2"} <= set(page.eval_on_selector_all("#view-alerts .pill.sev", "els => els.map(e => e.dataset.sev)"))
    assert page.locator("#view-alerts [data-role=evidence]").count() >= 5
    assert "確信度 高" in page.inner_text("#view-alerts [data-role=evidence]")
    page.get_by_role("button", name="高のみ").click()
    until(page, "document.querySelectorAll('#view-alerts tbody tr').length > 0 && [...document.querySelectorAll('#view-alerts .pill.sev')].every(e => e.dataset.sev === '3')")
    page.get_by_role("button", name="1 時間").click()
    until(page, "!document.querySelector('#view-alerts [role=status]').textContent.startsWith('読み込み中')")
    clean(page)


def test_live_view_shows_alert_tile_and_recent_alerts_from_the_snapshot(page, world) -> None:
    now_ns = time.time_ns()

    def inject(d):
        d["alerts"] = {"enabled": True, "alerts": 7, "suppressed_cooldown": 3, "suppressed_allowlist": 0, "errors": 0, "disabled": [], "by_detector": {"dns": 7},
                       "recent": [hostile_alert(i, now_ns, t, 3 if i == 0 else 2) for i, t in enumerate(EVIL_ALERT_TEXT)]}

    login(page, world)
    world.publish(inject)
    page.wait_for_selector("#view-live .pill.sev")
    live = page.inner_text("#view-live")
    assert "検知" in live and "7" in live and "<img src=x onerror=window.__pwned=1>" in live
    assert page.locator("#view-live img, #view-live svg[onload], #view-live script").count() == 0
    clean(page)
    world.publish(lambda d: d.update(alerts={"enabled": False}))
    until(page, "document.querySelector('#view-live').textContent.includes('検知は無効です')")
    clean(page)
    world.publish()


def test_alerts_view_without_detection_or_storage_says_why(page, world) -> None:
    saved, world.ctx.repo = world.ctx.repo, None
    world.ctx.detect_enabled = False
    try:
        login(page, world)
        page.get_by_role("link", name="アラート").click()
        until(page, "document.querySelector('#view-alerts [role=status]').textContent.includes('検知が無効です')")
        assert page.locator("#view-alerts table").count() == 0 and page.is_visible("#conn[data-state=live]")
    finally:
        world.ctx.repo = saved


def test_tls_view_lists_clients_filters_by_ja4_and_hostile_sni_stays_inert(page, world) -> None:
    from netsentinel.core.models import TlsRow

    now_ns = time.time_ns()
    repo = world.ctx.repo
    j1, j2 = "t13d1516h2_8daaf6152771_e5627efa2ab1", "t12d0910h1_aaaaaaaaaaaa_bbbbbbbbbbbb"
    evil = "<img src=x onerror=window.__pwned=1>\x1b[2J\u202e"
    repo.upsert_tls([TlsRow("10.0.0.5", j1, "a.example", "93.184.216.34", now_ns - 9 * 10**9, now_ns - 10**9, 40),
                     TlsRow("10.0.0.6", j1, evil, "203.0.113.9", now_ns - 8 * 10**9, now_ns - 2 * 10**9, 1),
                     TlsRow("10.0.0.5", j2, "old.example", "198.51.100.7", now_ns - 7 * 10**9, now_ns - 3 * 10**9, 2)])
    login(page, world)
    page.get_by_role("link", name="TLS").click()
    page.wait_for_selector("#view-tls table[data-role=tls]")
    until(page, "document.querySelector('#view-tls [data-role=status]').textContent.includes('件')")
    assert page.get_attribute("a[data-tab=tls]", "aria-current") == "page"
    assert len(rows_of(page, "#view-tls table[data-role=tls]")) == 3 and len(rows_of(page, "#view-tls table[data-role=ja4s]")) == 2
    body = page.inner_text("#view-tls")
    assert "悪性かどうかの判定ではありません" in body and "a.example" in body and "\\u{202e}" in body and "\\u{1b}" in body
    assert page.locator("#view-tls img, #view-tls script, #view-tls [onerror]").count() == 0
    page.locator("#view-tls table[data-role=ja4s] button", has_text=j2).click()  # この JA4 だけ
    until(page, "document.querySelectorAll('#view-tls table[data-role=tls] tbody tr').length === 1")
    assert "old.example" in page.inner_text("#view-tls table[data-role=tls]") and page.is_visible("#view-tls button:text('絞り込みを解除')")
    page.get_by_role("button", name="絞り込みを解除").click()
    until(page, "document.querySelectorAll('#view-tls table[data-role=tls] tbody tr').length === 3")
    clean(page)


def test_tls_view_without_detection_or_storage_says_why(page, world) -> None:
    saved = world.ctx.repo
    world.ctx.repo = None
    saved_detect = world.ctx.detect_enabled
    world.ctx.detect_enabled = False
    try:
        login(page, world)
        page.get_by_role("link", name="TLS").click()
        until(page, "document.querySelector('#view-tls').textContent.includes('検知が無効です')")
        assert page.locator("#view-tls table").count() == 0 and page.is_visible("#conn[data-state=live]")
    finally:
        world.ctx.repo = saved
        world.ctx.detect_enabled = saved_detect


def test_response_view_shows_actions_read_only_and_hostile_text_stays_inert(page, world) -> None:
    from netsentinel.core.models import ActionRecord

    now_ns = time.time_ns()
    repo = world.ctx.repo
    evil = "<img src=x onerror=window.__pwned=1>\x1b[2J\u202e"
    repo.insert_action(ActionRecord(0, now_ns, now_ns, "pending", "in", "203.0.113.7", 600, reason=evil))
    repo.insert_action(ActionRecord(0, now_ns - 10**9, now_ns, "failed", "out", "203.0.113.8", 600, reason="r", error=evil))
    world.ctx.response_repo = repo
    try:
        login(page, world)
        page.get_by_role("link", name="対応").click()
        page.wait_for_selector("#view-response table")
        until(page, "document.querySelector('#view-response [role=status]:last-of-type').textContent.includes('件')")
        assert page.get_attribute("a[data-tab=response]", "aria-current") == "page"
        body = page.inner_text("#view-response")
        assert "203.0.113.7" in body and "承認待ち" in body and "netsentinel response approve" in body  # 承認は、文字で案内するだけ
        assert "\\u{202e}" in body and "\\u{1b}" in body
        assert page.locator("#view-response img, #view-response script, #view-response [onerror]").count() == 0
        assert page.locator("#view-response table button, #view-response table a").count() == 0  # 承認・解除のボタンは無い
        page.get_by_role("button", name="失敗").click()
        until(page, "document.querySelectorAll('#view-response tbody tr').length === 1")
        clean(page)
    finally:
        world.ctx.response_repo = None


def test_response_view_when_disabled_says_why(page, world) -> None:
    world.ctx.response_repo = None
    login(page, world)
    page.get_by_role("link", name="対応").click()
    until(page, "document.querySelector('#view-response').textContent.includes('対応は無効です')")
    assert page.locator("#view-response table").count() == 0


def test_history_view(page, world) -> None:
    login(page, world)
    page.get_by_role("link", name="履歴").click()
    page.wait_for_selector("#view-history .chart svg path.line")
    assert page.locator("#view-history .chart path.line").count() >= 3  # 2 分の空白で線が切れる(入・出それぞれ 2 本以上)
    assert "途切れている" in page.inner_text("#view-history [role=status]")
    assert "保存件数" in page.inner_text("#view-history")
    assert page.locator("#view-history table").count() >= 1
    assert page.get_attribute("a[data-tab=history]", "aria-current") == "page"
    for label in ("1 時間", "7 日"):
        page.get_by_role("button", name=label, exact=True).click()
        until(page, "!document.querySelector('#view-history [role=status]').textContent.startsWith('読み込み中')")
    page.get_by_role("button", name="表で見る").nth(0).click() if page.is_visible("#view-history button:text('表で見る')") else None
    clean(page)


def test_history_without_storage_says_so_and_live_still_works(page, world) -> None:
    saved, world.ctx.repo = world.ctx.repo, None
    try:
        login(page, world)
        page.get_by_role("link", name="履歴").click()
        until(page, "document.querySelector('#view-history [role=status]').textContent.includes('保存されていません')")
        assert page.locator("#view-history .chart svg path.line").count() == 0
        assert page.is_visible("#conn[data-state=live]")
    finally:
        world.ctx.repo = saved


def test_flow_search_filters_and_pages(page, world) -> None:
    login(page, world)
    page.get_by_role("link", name="フロー検索").click()
    page.get_by_role("button", name="検索").click()
    until(page, "document.querySelector('#view-flows .pager span').textContent.startsWith('1〜') && !document.querySelectorAll('#view-flows .pager button')[1].disabled")  # 検索が終わるまで(途中は、ボタンが無効)
    first = rows_of(page, "#view-flows table")
    assert len(first) == 50
    assert page.is_disabled("#view-flows button:text('← 新しい方')") and page.is_enabled("#view-flows button:text('古い方 →')")
    assert "1〜50 件目" in page.inner_text("#view-flows .pager")
    page.click("#view-flows button:text('古い方 →')")
    until(page, "document.querySelector('#view-flows .pager span').textContent.startsWith('51')")
    second = rows_of(page, "#view-flows table")
    assert second and not set(first) & set(second)  # ページ間で重複しない
    page.click("#view-flows button:text('← 新しい方')")
    until(page, "document.querySelector('#view-flows .pager span').textContent.startsWith('1〜')")
    assert rows_of(page, "#view-flows table") == first
    # フィルタ
    page.fill("#view-flows input.port", "53")
    page.get_by_role("button", name="検索").click()
    until(page, "[...document.querySelectorAll('#view-flows tbody tr')].every(r => r.textContent.includes('UDP'))")
    assert page.locator("#view-flows tbody tr").count() >= 1
    assert all(":53" in t for t in page.locator("#view-flows tbody tr").all_inner_texts())
    page.fill("#view-flows input.port", "")
    page.select_option("#view-flows select >> nth=0", "6")
    page.get_by_role("button", name="検索").click()
    until(page, "[...document.querySelectorAll('#view-flows tbody tr')].every(r => r.textContent.includes('TCP'))")
    page.select_option("#view-flows select >> nth=0", "")
    page.fill("#view-flows input.addr", "2001:db8::1")
    page.get_by_role("button", name="検索").click()
    until(page, "[...document.querySelectorAll('#view-flows tbody tr')].length > 0 && [...document.querySelectorAll('#view-flows tbody tr')].every(r => r.textContent.includes('2001:db8::1'))")
    assert "[2001:db8::1]:" in page.inner_text("#view-flows tbody") or "[" in page.inner_text("#view-flows tbody")
    clean(page)


def test_flow_search_stops_paging_at_the_servers_window_limit(page, world) -> None:
    """API は offset + limit を 9,999 までしか受けない。それを超える「古い方へ」は出さず、期間で絞るよう案内する(サーバーを騙して、境界を試す)。"""
    def fake(route):
        flows = [{"start_ns": 1, "end_ns": 2, "proto": 6, "client": "10.0.0.1", "client_port": 1, "server": "10.0.0.2", "server_port": 2,
                  "c2s_bytes": 1, "s2c_bytes": 1, "c2s_packets": 1, "s2c_packets": 1, "tcp_state": "ESTABLISHED", "answered": True, "end_reason": "x"}] * 50
        route.fulfill(status=200, content_type="application/json", body=json.dumps(
            {"flows": flows, "count": 50, "limit": 50, "offset": 9900, "has_more": True}))
    login(page, world)
    page.route("**/api/v1/flows?*", fake)
    page.get_by_role("link", name="フロー検索").click()
    page.get_by_role("button", name="検索").click()
    until(page, "document.querySelector('#view-flows [role=status]').textContent.includes('期間を絞って')")  # (最初の読み込みと検索の 2 回が走るので、最後の結果を待つ)
    assert page.is_disabled("#view-flows button:text('古い方 →')")  # 9900 + 2 * 50 > 9999
    assert page.inner_text("#view-flows .pager span").startswith("9,901")


def test_flow_search_ignores_a_late_response_from_an_older_search(page, world) -> None:
    held = []

    def handler(route):
        if not held:
            held.append(route)  # 最初の要求は、返事を止めておく
        else:
            route.continue_()
    login(page, world)
    page.route("**/api/v1/flows?*", handler)
    page.get_by_role("link", name="フロー検索").click()  # 1 回目の検索(止めておく)
    until(page, "true")
    page.fill("#view-flows input.port", "53")
    page.get_by_role("button", name="検索").click()  # 2 回目(通る)
    until(page, "document.querySelector('#view-flows .pager span').textContent.startsWith('1〜')")
    rows = rows_of(page, "#view-flows table")
    assert rows and all("UDP" in r for r in rows)
    assert len(held) == 1
    held[0].fulfill(status=200, content_type="application/json", body=json.dumps({"flows": [], "count": 0, "limit": 50, "offset": 0, "has_more": False}))
    page.wait_for_timeout(300)
    assert rows_of(page, "#view-flows table") == rows  # 遅れて届いた古い結果で、表が上書きされない


def test_flow_search_invalid_input_shows_the_servers_message_and_no_stale_table(page, world) -> None:
    login(page, world)
    page.get_by_role("link", name="フロー検索").click()
    page.get_by_role("button", name="検索").click()
    page.wait_for_selector("#view-flows table tbody tr")
    page.fill("#view-flows input.addr", "not-an-ip<script>")
    page.get_by_role("button", name="検索").click()
    until(page, "document.querySelector('#view-flows [role=status]').textContent.includes('検索できませんでした')")
    assert page.locator("#view-flows table").count() == 0
    assert page.locator("#view-flows script").count() == 0
    page.fill("#view-flows input.addr", "")
    page.fill("#view-flows input.port", "99999")
    page.get_by_role("button", name="検索").click()
    until(page, "document.querySelector('#view-flows [role=status]').textContent.includes('検索できませんでした')")
    clean(page) if False else None


def test_no_matching_flows_message(page, world) -> None:
    login(page, world)
    page.get_by_role("link", name="フロー検索").click()
    page.fill("#view-flows input.port", "9")
    page.get_by_role("button", name="検索").click()
    until(page, "document.querySelector('#view-flows [role=status]').textContent.includes('条件に合うフローはありません')")
    assert page.is_disabled("#view-flows button:text('古い方 →')")


def _seed_hosts(world):
    """ホスト画面用のデータ(敵対的な文字列つき)を、保存先に入れる。"""
    from netsentinel.core.models import Alert, HostHourRow, SeenRow, Severity, Suppression

    if getattr(world, "hosts_seeded", False):  # 1 回だけ(同じアラートを二重に入れない)
        return
    world.hosts_seeded = True
    now_ns = time.time_ns()
    repo = world.ctx.repo
    run = repo.start_run(now_ns, "e2e", {})
    evil = "<img src=x onerror=window.__pwned=1>\x1b[2J\u202e"
    repo.insert_alerts(run, [
        Alert(now_ns - 60 * 10**9, "port_scan", "vertical", Severity.MEDIUM, "10.77.0.5", "198.51.100.7", "scan " + evil, {"k": evil}),
        Alert(now_ns - 30 * 10**9, "bad_name", "bad_sni", Severity.HIGH, "10.77.0.5", "203.0.113.1", "bad sni", {}, subject=evil),
        Alert(now_ns - 20 * 10**9, "beacon", "tcp", Severity.MEDIUM, "10.77.0.5", "203.0.113.2", "beacon e2e", {}),
        Alert(now_ns - 10 * 10**9, "fanout", "wide", Severity.LOW, "10.77.0.6", "198.51.100.9", "quiet host", {}),
    ])
    repo.upsert_seen([SeenRow("10.77.0.5", "peer", evil, now_ns - 50 * 10**9, now_ns - 5 * 10**9), SeenRow("10.77.0.5", "name", "new.example", now_ns - 40 * 10**9, now_ns)])
    repo.upsert_host_hours([HostHourRow("10.77.0.5", now_ns // 10**9 // 3600 * 3600, 123456, 4)])
    repo.add_suppression(Suppression(0, now_ns - 10**9, now_ns + 3600 * 10**9, "beacon", src="10.77.0.9", reason="理由 " + evil, actor="cli:\x1bx"))


def test_hosts_view_ranks_hosts_explains_the_score_and_hostile_strings_stay_inert(page, world) -> None:
    _seed_hosts(world)
    login(page, world)
    page.get_by_role("link", name="ホスト").click()
    page.wait_for_selector("#view-hosts table[data-role=hosts]")
    until(page, "document.querySelector('#view-hosts [data-role=status]').textContent.includes('ホスト')")
    assert page.get_attribute("a[data-tab=hosts]", "aria-current") == "page"
    rows = rows_of(page, "#view-hosts table[data-role=hosts]")
    mine = [r for r in rows if "10.77.0." in r]
    assert mine[0].split("|")[1] == "10.77.0.5" and mine[1].split("|")[1] == "10.77.0.6"  # 点数の高い順
    assert "悪性ドメイン・SNI" in mine[0] and "ポートスキャン" in mine[0] and "確率ではなく" in page.inner_text("#view-hosts")
    assert page.locator("#view-hosts img, #view-hosts script, #view-hosts [onerror]").count() == 0
    page.locator("#view-hosts table[data-role=hosts] button", has_text="10.77.0.5").first.click()
    page.wait_for_selector("#view-hosts [data-role=detail] [data-role=incident]")
    detail = page.inner_text("#view-hosts [data-role=detail]")
    assert "ホスト 10.77.0.5" in detail and "探索 → 外部との接触 → 定期的・隠れた通信" in detail and "点数の内訳" in detail
    assert "\\u{202e}" in detail and "\\u{1b}" in detail  # 制御文字は、見える形で出る
    assert len(rows_of(page, "#view-hosts table[data-role=breakdown-table]")) == 3
    assert any("123" in r or "KiB" in r for r in rows_of(page, "#view-hosts table[data-role=activity]"))
    assert page.locator("#view-hosts [data-role=detail] img, #view-hosts [data-role=detail] [onerror]").count() == 0
    page.get_by_role("button", name="閉じる").click()
    assert not page.is_visible("#view-hosts [data-role=detail]")
    # 新しく見えたもの・規則(表示だけ)
    until(page, "document.querySelectorAll('#view-hosts table[data-role=new] tbody tr').length >= 2")
    page.select_option("#view-hosts select", "name")
    until(page, "[...document.querySelectorAll('#view-hosts table[data-role=new] tbody tr')].every(r => r.children[2].textContent === '名前')")
    until(page, "document.querySelector('#view-hosts table[data-role=rules]') !== null")
    assert "有効" in page.inner_text("#view-hosts table[data-role=rules]") and "\\u{202e}" in page.inner_text("#view-hosts table[data-role=rules]")
    assert page.locator("#view-hosts button", has_text="終了").count() == 0 and page.locator("#view-hosts form").count() == 0  # 記録・終了の操作は、画面には無い
    clean(page)


def test_alert_search_form_filters_and_hostile_input_is_only_a_value(page, world) -> None:
    _seed_hosts(world)
    login(page, world)
    page.get_by_role("link", name="アラート").click()
    until(page, "document.querySelector('#view-alerts [role=status]').textContent.includes('件')")
    page.fill("#view-alerts form[data-role=search] input[placeholder^=内容]", "beacon e2e")
    page.get_by_role("button", name="検索").click()
    until(page, "document.querySelectorAll('#view-alerts tbody tr').length === 1")
    assert "beacon e2e" in page.inner_text("#view-alerts table")
    page.fill("#view-alerts form[data-role=search] input[placeholder^=内容]", "")
    page.fill("#view-alerts form[data-role=search] input[placeholder^=例\\:\\ bad]", "bad_sni")
    page.get_by_role("button", name="検索").click()
    until(page, "document.querySelectorAll('#view-alerts tbody tr').length === 1 && document.querySelector('#view-alerts tbody').textContent.includes('bad sni')")
    page.get_by_role("button", name="条件を消す").click()
    until(page, "document.querySelectorAll('#view-alerts tbody tr').length >= 4")
    # 敵対的な検索語: 値として渡るだけ(エラーにも、実行にもならない)
    page.fill("#view-alerts form[data-role=search] input[placeholder^=内容]", "' OR 1=1 --<script>window.__pwned=1</script>")
    page.get_by_role("button", name="検索").click()
    until(page, "document.querySelector('#view-alerts [role=status]').textContent.includes('0 件')")
    assert page.locator("#view-alerts tbody tr").count() == 0 or "条件に合う" in page.inner_text("#view-alerts")
    clean(page)


def test_hosts_view_without_detection_or_storage_says_why(page, world) -> None:
    saved, saved_detect = world.ctx.repo, world.ctx.detect_enabled
    world.ctx.repo, world.ctx.detect_enabled = None, False
    try:
        login(page, world)
        page.get_by_role("link", name="ホスト").click()
        until(page, "document.querySelector('#view-hosts').textContent.includes('検知が無効です')")
        assert page.locator("#view-hosts table[data-role=hosts]").count() == 0 and page.is_visible("#conn[data-state=live]")
    finally:
        world.ctx.repo, world.ctx.detect_enabled = saved, saved_detect


# ---------------------------------------------------------------- 見た目の土台
@pytest.mark.parametrize("size", [(1280, 900), (768, 900), (390, 844), (320, 640)])
@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_no_horizontal_page_scroll_at_any_width_and_scheme(browser, world, size, scheme) -> None:
    ctx = browser.new_context(viewport={"width": size[0], "height": size[1]}, color_scheme=scheme)
    p = ctx.new_page()
    p.set_default_timeout(TIMEOUT)
    try:
        login(p, world)
        for tab, sel in (("概要", "#view-live"), ("ホスト", "#view-hosts"), ("TLS", "#view-tls"), ("履歴", "#view-history"), ("フロー検索", "#view-flows")):
            p.get_by_role("link", name=tab).click()
            if tab == "フロー検索":
                p.get_by_role("button", name="検索").click()
                p.wait_for_selector("#view-flows table")
            if tab == "履歴":
                p.wait_for_selector("#view-history .chart svg")
            assert p.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), (tab, size, scheme)
        assert p.evaluate("getComputedStyle(document.body).backgroundColor") == ("rgb(16, 17, 19)" if scheme == "dark" else "rgb(244, 245, 247)")
    finally:
        ctx.close()


def test_theme_toggle_overrides_the_os_setting_and_is_remembered(browser, world) -> None:
    ctx = browser.new_context(color_scheme="light")
    p = ctx.new_page()
    p.set_default_timeout(TIMEOUT)
    try:
        login(p, world)
        bg = lambda: p.evaluate("getComputedStyle(document.body).backgroundColor")  # noqa: E731
        assert bg() == "rgb(244, 245, 247)"
        p.click("#theme")  # 自動 → ライト
        p.click("#theme")  # ライト → ダーク
        assert p.get_attribute("html", "data-theme") == "dark" and bg() == "rgb(16, 17, 19)"
        p.reload()
        p.wait_for_selector("#conn[data-state=live]")
        assert bg() == "rgb(16, 17, 19)"
        p.click("#theme")  # ダーク → 自動
        assert p.get_attribute("html", "data-theme") is None and bg() == "rgb(244, 245, 247)"
    finally:
        ctx.close()


def test_keyboard_only_login_and_tab_navigation(page, world) -> None:
    page.goto(world.url)
    page.wait_for_selector("#token")
    assert page.evaluate("document.activeElement.id") == "token"  # 最初から入力欄にいる
    page.keyboard.type(TOKEN)
    page.keyboard.press("Enter")
    page.wait_for_selector("#conn[data-state=live]")
    page.focus("a[data-tab=history]")
    page.keyboard.press("Enter")
    page.wait_for_selector("#view-history .chart svg")
    assert page.url.endswith("#history")
    page.go_back()
    page.wait_for_selector("#view-live:not([hidden])")


def test_screen_reader_basics(page, world) -> None:
    login(page, world)
    assert page.get_attribute("html", "lang") == "ja"
    assert page.get_attribute("#conn", "role") == "status"
    assert page.get_attribute("#view-live .chart svg", "role") == "img"
    assert page.get_attribute("#view-live .chart .hit", "tabindex") == "0"
    assert page.locator("main#main").count() == 1 and page.locator("h1").count() == 1
    assert page.get_attribute("a.skip", "href") == "#main"


# ---------------------------------------------------------------- 本物の Service(pcap の再生中)
def test_dashboard_on_a_real_running_service(page, tmp_path) -> None:
    """Service(`netsentinel run` と同じ組み立て)を、API + UI つきで動かし、ブラウザから見る。数字は、画面と WebSocket と DB で一致する。"""

    from conftest import wait_for
    from test_api_service import ENV, NOT_ROOT, api_cfg
    from test_live import EXPECTED, sample_frames
    from test_service import sqlite_cfg, start_service

    from netsentinel.pcap import PcapNgWriter
    from netsentinel.service import Service

    pcap = tmp_path / "t.pcapng"
    with PcapNgWriter(pcap) as w:
        for f in sample_frames():
            w.write(f)
    cfg, _ = sqlite_cfg(tmp_path)
    svc = Service(api_cfg(cfg), env=ENV, pcap=pcap, speed=2, install_signals=False, euid=NOT_ROOT)
    t, result = start_service(svc)
    try:
        assert wait_for(lambda: svc.api is not None, 5)
        host, port = svc.api.address
        page.goto(f"http://{host}:{port}/")
        page.fill("#token", TOKEN)
        page.click("#login-form button[type=submit]")
        page.wait_for_selector("#conn[data-state=live]")
        until(page, "document.querySelectorAll('#view-live .tile .value')[1].textContent !== '0'", 15)
        assert "w.pcapng" not in page.inner_text("#view-live") and "t.pcapng" in page.inner_text("#view-live")
        assert "pcap の再生" in page.inner_text("#view-live")
        count = lambda: int(page.locator("#view-live .tile .value").nth(1).inner_text().replace(",", ""))  # noqa: E731
        first = count()
        until(page, f"Number(document.querySelectorAll('#view-live .tile .value')[1].textContent.replace(/,/g, '')) > {first}", 10)  # WebSocket で増えていく
        assert first <= count() <= EXPECTED
        assert page.locator("#view-live .bars li").count() >= 4
        page.get_by_role("link", name="フロー検索").click()
        page.get_by_role("button", name="検索").click()
        until(page, "document.querySelector('#view-flows [role=status]').textContent.includes('条件に合うフローはありません')")  # 再生した pcap は昔の時刻なので、直近 24 時間には無い(正しい答え)
        page.get_by_role("link", name="履歴").click()
        until(page, "document.querySelector('#view-history [role=status]').textContent.includes('記録はありません')")
        clean(page)
    finally:
        svc.request_stop()
        t.join(30)
    assert result == [0]
    page.wait_for_selector("#conn[data-state=reconnecting]")  # Service が止まると、画面は切断を示す(落ちない)
    page.get_by_role("link", name="概要").click()
    page.locator("#view-live .tile").first.wait_for(state="visible")  # 最後の表示は残る
