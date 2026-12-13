"""UI(HTML/CSS/JS)の静的な検査: 危険な API・インラインのコード・外部への参照が、ひとつも無いこと。

ブラウザの CSP / Trusted Types が最後の砦。これは、その手前(書いた時点)で止めるための検査。
"""

from __future__ import annotations

import re
from importlib import resources

import pytest

STATIC = resources.files("netsentinel.api") / "static"
JS = sorted(p.name for p in STATIC.iterdir() if p.name.endswith(".js"))


def read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$|(?<=[\s;,)}])//\s.*$", "", src)


FORBIDDEN = [
    r"\binnerHTML\b", r"\bouterHTML\b", r"\binsertAdjacentHTML\b", r"\bdocument\.write", r"\beval\s*\(", r"\bnew\s+Function\b",
    r"\bsetTimeout\s*\(\s*[\"'`]", r"\bsetInterval\s*\(\s*[\"'`]", r"\bsrcdoc\b", r"\bcreateContextualFragment\b", r"\bDOMParser\b",
    r"\bimportScripts\b", r"\bpostMessage\b", r"\blocation\s*=[^=]", r"\blocation\.(href|assign|replace)\s*=", r"\bwindow\.open\b",
    r"\bXMLHttpRequest\b", r"\bsendBeacon\b", r"\bEventSource\b", r"\bdocument\.cookie\b", r"\bsetAttribute\(\s*[\"']on", r"\bjavascript:",
    r"\.style\.cssText", r"\bsetAttribute\(\s*[\"']style", r"\btrustedTypes\b", r"\bcreatePolicy\b", r"\bimport\s*\(",
]


@pytest.mark.parametrize("name", JS)
@pytest.mark.parametrize("pattern", FORBIDDEN)
def test_js_has_no_dangerous_api(name: str, pattern: str) -> None:
    assert not re.search(pattern, strip_comments(read(name))), (name, pattern)


@pytest.mark.parametrize("name", JS)
def test_js_has_no_external_urls_and_only_relative_imports(name: str) -> None:
    src = strip_comments(read(name))
    assert not re.findall(r"https?://(?!www\.w3\.org/2000/svg)[^\s\"'`]+", src), name
    for spec in re.findall(r"""(?:from|import)\s+["']([^"']+)["']""", src):
        assert spec.startswith("./") and spec.endswith(".js"), (name, spec)


@pytest.mark.parametrize("name", JS)
def test_js_is_strict_modules_and_has_no_globals_leak(name: str) -> None:
    src = strip_comments(read(name))
    assert not re.search(r"\bwindow\.\w+\s*=[^=]", src) and not re.search(r"\bglobalThis\.\w+\s*=[^=]", src)
    assert not re.search(r"\bwith\s*\(", src)


def test_html_has_no_inline_script_style_or_event_handlers() -> None:
    html = read("index.html")
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)  # src の無い(= インラインの)script
    assert "<style" not in html and not re.search(r"\sstyle\s*=", html)
    assert not re.search(r"\son[a-z]+\s*=", html, re.I) and "javascript:" not in html.lower()
    assert not re.search(r"<(iframe|object|embed|form\s+[^>]*action|link\s+[^>]*rel=[\"']?(?:preload|prefetch|import))", html, re.I)
    assert all(m.startswith("/static/") for m in re.findall(r'(?:src|href)="(/[^"#]*)"', html))
    assert 'rel="stylesheet" href="/static/style.css"' in html


def test_css_has_no_external_references_or_imports() -> None:
    css = strip_comments(read("style.css"))
    assert "@import" not in css and "url(" not in css and "expression(" not in css and not re.search(r"https?:", css)


def test_every_js_module_is_reachable_from_app_js() -> None:
    seen: set[str] = set()
    todo = ["app.js"]
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        todo += [s[2:] for s in re.findall(r"""from\s+["']([^"']+)["']""", read(n))]
    assert seen == set(JS)


def test_favicon_svg_has_no_script_or_external_reference() -> None:
    svg = read("favicon.svg")
    assert not re.search(r"<script|on\w+\s*=|href\s*=|<foreignObject|<image|url\(", svg, re.I)


def test_dynamic_text_goes_through_text_apis_only() -> None:
    """el() / svg() は文字列の子を createTextNode、text 属性を textContent で入れる(util.js)。"""
    util = strip_comments(read("util.js"))
    assert "textContent = String(value)" in util and "document.createTextNode(String(child))" in util
