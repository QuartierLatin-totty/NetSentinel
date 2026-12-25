"""悪性ドメインの検知: 利用者が用意した一覧の名前を、内部の機器が DNS で問い合わせた / TLS の SNI にした。

  bad_domain_query: DNS の問い合わせの名前が、一覧の名前(またはその配下)に一致した(MEDIUM。問い合わせただけで、接続したとは限らない)。
  bad_sni:          TLS の ClientHello の SNI が一致した(HIGH。接続をはじめている)。

一覧は設定したファイルだけを起動時に読む(ネットワークからは取得しない。ip 一覧・JA4 一覧と同じ安全な読み込み)。照合は完全一致と、ラベルの境目での末尾一致
(一覧に example.test があれば、a.b.example.test は一致、notexample.test は不一致)。大文字小文字・末尾のドットは無視する。
**自動の遮断には結び付けない**。状態は、一覧(上限つき)と、同じ(機器, 名前)を cooldown のあいだ繰り返し数えないための上限つきの記憶だけ。
"""

from __future__ import annotations

import logging
import re
from collections import OrderedDict
from collections.abc import Sequence

from netsentinel.core.errors import ConfigError
from netsentinel.core.models import Alert, Confidence, DnsEvent, Severity, TlsEvent, evidence
from netsentinel.core.models.tls_event import TLS_OK
from netsentinel.detect.base import NS, DetectContext, Detector, Emit
from netsentinel.detect.config import BadNameConfig
from netsentinel.detect.history import is_special_addr
from netsentinel.detect.listfile import read_safe_text
from netsentinel.detect.netset import ip_text

log = logging.getLogger("netsentinel.detect")
_NAME_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$")
_HOSTS_IPS = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1", "0", "::0"})


def normalize_name(text: str) -> str:
    return text.strip().lower().rstrip(".")


def load_name_list(path: str, *, max_entries: int, max_bytes: int) -> tuple[frozenset[str], int]:
    """名前の一覧ファイル(1 行 1 件)を読む。(名前の集合, 読めなかった行の数)。

    行の先頭の語を名前とする(先頭が 0.0.0.0 / 127.0.0.1 の hosts 形式なら、2 番目の語)。"*.example.test" と ".example.test" は example.test と同じ。
    ラベルが 1 つだけ(com など)のもの・名前として読めないものは、読み飛ばす(com と書いて、すべてに一致させない)。読めた行が 1 つも無ければ、エラー。
    """
    text = read_safe_text(path, "[detect.bad_name] files", max_bytes)
    found: set[str] = set()
    skipped = 0
    first_bad = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(";"):
            continue
        parts = line.split()
        token = parts[1] if parts[0] in _HOSTS_IPS and len(parts) > 1 else parts[0]
        name = normalize_name(token.removeprefix("*."))
        name = name.lstrip(".")
        if len(name) <= 253 and _NAME_RE.match(name) and not name.replace(".", "").isdigit():
            found.add(name)
            if len(found) > max_entries:
                raise ConfigError(f"[detect.bad_name] files {path}: 項目が多すぎます(上限 {max_entries}。max_entries で変えられます)")
        else:
            skipped += 1
            first_bad = first_bad or line[:60]
    if not found and skipped:
        raise ConfigError(f"[detect.bad_name] files {path}: ドメイン名として読める行がありません(例: {first_bad!r})")
    return frozenset(found), skipped


class BadNameDetector(Detector):
    name = "bad_name"
    key_by_dst = False  # 同じ機器が同じ名前を、別の DNS サーバー・別のアドレスへ使っても 1 件にまとめる(対象 = 一覧の名前)
    wants_events = True
    wants_tls = True

    def __init__(self, cfg: BadNameConfig, emit: Emit, ctx: DetectContext, *, names: frozenset[str] | None = None) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        if names is None:
            acc: set[str] = set()
            for path in cfg.files:
                got, skipped = load_name_list(path, max_entries=cfg.max_entries, max_bytes=cfg.max_file_bytes)
                acc |= got
                if len(acc) > cfg.max_entries:
                    raise ConfigError(f"[detect.bad_name] files: 項目が多すぎます(上限 {cfg.max_entries})")
                log.info("悪性ドメインの一覧を読みました: %s(%d 件)", path, len(got))
                if skipped:
                    log.warning("悪性ドメインの一覧 %s: 読めない行が %d 行ありました", path, skipped)
            names = frozenset(acc)
        self.names = names
        self._reported: OrderedDict[tuple[str, bytes, str], int] = OrderedDict()
        self.hits = 0

    def match(self, name: str) -> str:
        """名前が一覧にあれば、一致した一覧の名前(いちばん長いもの)。無ければ ""。"""
        n = normalize_name(name)
        if not n or len(n) > 253 or "." not in n:
            return ""
        names = self.names
        while True:
            if n in names:
                return n
            i = n.find(".")
            if i < 0 or "." not in n[i + 1:]:
                return ""
            n = n[i + 1:]

    def _fresh(self, kind: str, host: bytes, listed: str, ts_ns: int) -> bool:
        key = (kind, host, listed)
        last = self._reported.get(key)
        if last is not None and ts_ns - last < int(self.cfg.cooldown_s * NS):
            self._reported.move_to_end(key)
            return False
        self._reported[key] = ts_ns
        self._reported.move_to_end(key)
        while len(self._reported) > self.cfg.max_reported:
            self._reported.popitem(last=False)
        return True

    def on_events(self, events: Sequence[DnsEvent]) -> None:
        if not self.cfg.dns:
            return
        home = self.ctx.home
        for e in events:
            if e.is_response or e.status != 0 or not e.has_question or e.dport != 53 or not e.qname or e.src not in home:
                continue
            listed = self.match(e.qname)
            if not listed or not self._fresh("q", e.src, listed, e.ts_ns):
                continue
            self.hits += 1
            host, srv = ip_text(e.src), ip_text(e.dst)
            self._emit(Alert(
                e.ts_ns, self.name, "bad_domain_query", Severity.MEDIUM, host, srv,
                f"{host} が、悪性ドメインの一覧にある {listed} の名前を問い合わせました(問い合わせただけで、接続したとは限りません)",
                {"listed": listed, "name": e.qname.lower()[:100], **evidence(features={"listed": listed, "qtype": e.qtype, "exact": e.qname.lower().rstrip(".") == listed})},
                confidence=Confidence.HIGH, subject=listed))

    def on_tls(self, events: Sequence[TlsEvent]) -> None:
        if not self.cfg.sni:
            return
        home = self.ctx.home
        for e in events:
            if e.status != TLS_OK or e.hello is None or not e.hello.sni or e.src not in home or is_special_addr(e.dst):
                continue
            listed = self.match(e.hello.sni)
            if not listed or not self._fresh("s", e.src, listed, e.ts_ns):
                continue
            self.hits += 1
            host, dst = ip_text(e.src), ip_text(e.dst)
            ech = e.hello.ech  # ECH のときの SNI は外側の名前(本当の行き先ではない)
            self._emit(Alert(
                e.ts_ns, self.name, "bad_sni", Severity.HIGH if not ech else Severity.MEDIUM, host, dst,
                f"{host} が、悪性ドメインの一覧にある {listed} へ TLS 接続をはじめました(SNI)" + ("。ECH のため、SNI は外側の名前です" if ech else ""),
                {"listed": listed, "sni": e.hello.sni.lower()[:100], **evidence(features={"listed": listed, "dport": e.dport, "ech": ech})},
                confidence=Confidence.HIGH if not ech else Confidence.LOW, subject=listed))

    def tracked(self) -> int:
        return len(self._reported)
