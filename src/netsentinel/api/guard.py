"""Host ヘッダと Origin ヘッダの検査(DNS リバインディングと、他のサイトのページからの呼び出しへの備え)。

ループバックで待ち受けていても、ブラウザは「悪意のあるサイトのページ」から 127.0.0.1 に要求を送れる:
  * **Origin 検査**: ブラウザは、他のサイトから送る要求に Origin を付ける。許可した Origin(自分自身)だけを通す。
    Origin が無い要求(curl など、ブラウザ以外)は、トークンだけで認証する。
  * **Host 検査**: 攻撃者のドメインを 127.0.0.1 に解決させる(DNS リバインディング)と、ブラウザの目には「同じ Origin」になる。
    そのとき Host ヘッダは攻撃者のドメインのままなので、自分のアドレス以外の Host を拒否すれば防げる。
  * CORS のヘッダは**一切出さない**(別の Origin のページは、応答を読めない)。
"""

from __future__ import annotations

from collections.abc import Iterable


def _host_forms(host: str, port: int) -> set[str]:
    return {f"[{host}]:{port}" if ":" in host else f"{host}:{port}"}


class Guard:
    def __init__(self, bound_host: str, port: int, extra_origins: Iterable[str] = ()) -> None:
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"} | _host_forms(bound_host, port)
        self.hosts = frozenset(hosts)
        self.origins = frozenset({f"http://{h}" for h in hosts} | {o.lower() for o in extra_origins})

    def host_ok(self, host: str | None) -> bool:
        return host is not None and host.lower() in self.hosts

    def origin_ok(self, origin: str | None) -> bool:
        """Origin が無ければ通す(ブラウザ以外)。あれば、許可した Origin と**完全一致**(大文字小文字は区別しない)。"""
        return origin is None or origin.lower() in self.origins
