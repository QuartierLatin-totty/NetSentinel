"""ダッシュボード(UI)の静的ファイルの配信。HTML / CSS / JS だけ(ビルドなし、外部の読み込みなし)。

  * ファイルは起動時にメモリへ読み込む。**配るのは、下の一覧にあるものだけ**(パスをファイルシステムに当てない = パストラバーサルが起きようがない)。
  * ページ自体にデータは無い(トークンが無くても配る)。データは、ページの JS がトークンつきで API から読む。
  * ブラウザに「このページは何をしてよいか」を厳しく伝える(CSP):
      - スクリプトとスタイルは**自分のオリジンのファイルだけ**(インライン・eval なし)
      - **Trusted Types を必須**にする(`require-trusted-types-for 'script'` + ポリシー作成の禁止): `innerHTML` などへの文字列の代入は、ブラウザが拒否する。
        パケット由来の文字列(DNS 名など)がもし `innerHTML` に入っても、スクリプトとして実行されない(JS 側は `textContent` だけを使うが、二重の防御)
      - 接続先は自分のオリジンだけ(トークンを別の場所へ送れない)、フレームへの埋め込み・フォームの送信・`<base>` は不可
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from importlib import resources

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'")

# 配信するパス → (パッケージ内のファイル名, Content-Type)
_FILES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/style.css": ("style.css", "text/css; charset=utf-8"),
    "/static/favicon.svg": ("favicon.svg", "image/svg+xml"),
    **{f"/static/{n}.js": (f"{n}.js", "text/javascript; charset=utf-8") for n in ("app", "util", "client", "charts", "live", "alerts", "hosts", "tls", "response", "history", "flows")},
}

SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("X-Frame-Options", "DENY"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()"),
)


@dataclass(frozen=True, slots=True)
class Asset:
    body: bytes
    content_type: str
    etag: str
    is_html: bool


class UiAssets:
    def __init__(self, assets: dict[str, Asset]) -> None:
        self._assets = assets

    @classmethod
    def load(cls) -> UiAssets:
        root = resources.files("netsentinel.api") / "static"
        out: dict[str, Asset] = {}
        for path, (name, ctype) in _FILES.items():
            body = (root / name).read_bytes()
            out[path] = Asset(body, ctype, '"' + hashlib.sha256(body).hexdigest()[:16] + '"', ctype.startswith("text/html"))
        return cls(out)

    def get(self, path: str) -> Asset | None:
        return self._assets.get(path)

    def paths(self) -> list[str]:
        return sorted(self._assets)
