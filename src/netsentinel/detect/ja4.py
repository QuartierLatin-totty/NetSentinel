"""TLS クライアントの指紋(JA4)の検知(Step 20)。

**JA4 だけでは「悪性」とは言わない。** JA4 は ClientHello の形(版・暗号スイート・拡張・ALPN など)から作った、クライアントの実装(ブラウザ・ライブラリ・OS)
の目印で、正規のソフトも、更新・別のアプリ・別の端末で変わる。ここで出すのは、確信度の低い「いつもと違う」の知らせと、根拠だけ。
自動の対応(遮断)には使わない。

  * ja4_new:      学習を終えたホスト(TLS を見始めて learning_hours 時間以上)が、初めての JA4 を使った。他のホストがすでに使っているかを添える。
  * ja4_diverse:  1 ホストが window_s 秒(固定の窓)に max_distinct 種類以上の JA4 を使った。NAT・プロキシの背後に多数の端末がある場合も出る。
  * ja4_known:    利用者が自分で用意した JA4 の一覧(watch_files)に載っている JA4 を使った。一覧は、ネットワークから取得しない。
  * legacy_tls:   提示した最高の版が TLS 1.1 以下(SSL 3.0 / TLS 1.0 / 1.1 のみ)。古い機器・ライブラリの手がかり。
内部ホスト → 外部の ClientHello だけが対象。ECH(暗号化 ClientHello)のときの SNI は外側の名前で、本当の行き先ではない(根拠に ech を付ける)。
"""

from __future__ import annotations

import logging
import re
from collections import OrderedDict
from collections.abc import Sequence

from netsentinel.analysis.ja4 import is_grease
from netsentinel.core.errors import ConfigError
from netsentinel.core.models import Alert, Confidence, Severity, TlsEvent, evidence
from netsentinel.core.models.tls_event import TLS_OK
from netsentinel.detect.base import NS, DetectContext, Detector, Emit
from netsentinel.detect.config import Ja4Config
from netsentinel.detect.history import is_special_addr
from netsentinel.detect.listfile import read_safe_text
from netsentinel.detect.netset import ip_text

log = logging.getLogger("netsentinel.detect")
MAX_LIST_ENTRIES = 100_000
MAX_WINDOW_HOSTS = 1024
_JA4_RE = re.compile(r"^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")
_VERSION_NAMES = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1"}
_SPLIT = re.compile(r"[\s,;#]")
_SNI_SHOW = 80
NEW_PER_HOST_WINDOW = 5  # ja4_new は、1 ホストにつき 1 時間に 5 件まで(多種類の JA4 を使い回すホストで、通知が溢れない。超えた分は diverse が知らせる)


def load_ja4_list(path: str) -> tuple[frozenset[str], int]:
    """JA4 の一覧ファイル(1 行 1 件。# 以降はコメント。行の先頭の語だけを読む)を読む。(JA4 の集合, 読めなかった行の数)。
    ip 一覧と同じく、シンボリックリンクを追わず、通常のファイルで、誰でも書き換えられる状態でないものだけ。"""
    text = read_safe_text(path, "[detect.ja4] watch_files")
    found: set[str] = set()
    skipped = 0
    first_bad = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        token = _SPLIT.split(line, 1)[0]
        if _JA4_RE.match(token):
            found.add(token)
            if len(found) > MAX_LIST_ENTRIES:
                raise ConfigError(f"[detect.ja4] watch_files {path}: 項目が多すぎます(上限 {MAX_LIST_ENTRIES})")
        else:
            skipped += 1
            first_bad = first_bad or line[:60]
    if not found and skipped:
        raise ConfigError(f"[detect.ja4] watch_files {path}: JA4 として読める行がありません(例: {first_bad!r})")
    return frozenset(found), skipped


class Ja4Detector(Detector):
    name = "ja4"
    key_by_dst = False  # 同じホストの同じ種類・同じ JA4(版)は、宛先が違っても 1 件にまとめる
    wants_tls = True

    def __init__(self, cfg: Ja4Config, emit: Emit, ctx: DetectContext, *, watch: frozenset[str] | None = None) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        if watch is None:
            acc: set[str] = set()
            for path in cfg.watch_files:
                got, skipped = load_ja4_list(path)
                acc |= got
                log.info("JA4 の一覧を読みました: %s(%d 件)", path, len(got))
                if skipped:
                    log.warning("JA4 の一覧 %s: 読めない行が %d 行ありました", path, skipped)
            watch = frozenset(acc)
        self.watch = watch
        self._win: OrderedDict[str, tuple[int, set[str]]] = OrderedDict()  # ホスト → (窓の開始 秒, その窓で見た JA4)
        self._budget: OrderedDict[str, tuple[int, int]] = OrderedDict()  # ホスト → (窓の開始 秒, ja4_new を出した数)
        self.capped = 0  # 1 ホストの上限で、出さなかった ja4_new の数

    def on_tls(self, events: Sequence[TlsEvent]) -> None:
        cfg, home = self.cfg, self.ctx.home
        for e in events:
            if e.status != TLS_OK or e.hello is None or not e.ja4 or e.src not in home or e.dst in home or is_special_addr(e.dst):
                continue
            host, dst = ip_text(e.src), ip_text(e.dst)
            if not host or not dst:
                continue
            if e.ja4 in self.watch:
                self._known(e, host, dst)
            if cfg.new:
                self._new(e, host, dst)
            if cfg.diverse:
                self._diverse(e, host)
            if cfg.legacy:
                self._legacy(e, host, dst)

    # ------------------------------------------------------------ 種類ごと
    def _facts(self, e: TlsEvent) -> dict[str, object]:
        h = e.hello
        assert h is not None
        return {"ja4": e.ja4, "sni": h.sni[:_SNI_SHOW], "alpn": list(h.alpn[:4]), "dport": e.dport, "ech": h.ech}

    def _known(self, e: TlsEvent, host: str, dst: str) -> None:
        self._emit(Alert(
            e.ts_ns, self.name, "ja4_known", Severity.MEDIUM, host, dst,
            f"{host} が、あなたが用意した一覧にある JA4 のクライアントで TLS 接続しました(JA4 {e.ja4}、宛先 {dst}、SNI {self._facts(e)['sni'] or '-'})",
            {**self._facts(e), **evidence(observed=1, unit="件", features={"list": "watch_files"})}, confidence=Confidence.MEDIUM, subject=e.ja4))

    def _new(self, e: TlsEvent, host: str, dst: str) -> None:
        hist = self.ctx.history
        if hist is None:
            return
        if hist.ja4_novelty(host, e.ja4, e.ts_ns) != "new_ja4":  # learning / known / unknown(記録が上限)は出さない
            return
        if not self._allow_new(host, e.ts_ns // NS):
            self.capped += 1
            return
        others = hist.tls.hosts_using(e.ja4)  # いまの接続を記録する前なので、「ほかのホスト」の数
        known_elsewhere = others is not None and others > 0
        if others is None:
            where = "ほかのホストが使っているかは分かりません"
        elif others == 0:
            where = "このネットワークの他のホストでは見ていない JA4 です"
        else:
            where = f"ほかのホスト {others}{'+' if others >= 64 else ''} 台が使っている JA4 です"
        self._emit(Alert(
            e.ts_ns, self.name, "ja4_new", Severity.LOW, host, dst,
            f"{host} が、これまで使っていなかった JA4 のクライアントで TLS 接続しました(JA4 {e.ja4}、宛先 {dst}、SNI {self._facts(e)['sni'] or '-'}。{where})。"
            "アプリの追加・更新でも変わります",
            {**self._facts(e), "other_hosts": others, **evidence(observed=1, unit="件", features={"known_elsewhere": known_elsewhere})},
            confidence=Confidence.LOW if known_elsewhere else Confidence.MEDIUM, subject=e.ja4))

    def _allow_new(self, host: str, ts_s: int) -> bool:
        start, n = self._budget.get(host, (ts_s, 0))
        if ts_s - start >= 3600 or ts_s < start:
            start, n = ts_s, 0
        if n >= NEW_PER_HOST_WINDOW:
            return False
        if host not in self._budget and len(self._budget) >= MAX_WINDOW_HOSTS:
            self._budget.popitem(last=False)
        self._budget[host] = (start, n + 1)
        self._budget.move_to_end(host)
        return True

    def _diverse(self, e: TlsEvent, host: str) -> None:
        cfg = self.cfg
        ts_s = e.ts_ns // NS
        win = self._win.get(host)
        if win is None or ts_s - win[0] >= cfg.window_s or ts_s < win[0]:
            win = (ts_s, set())
            if host not in self._win and len(self._win) >= MAX_WINDOW_HOSTS:
                self._win.popitem(last=False)
        self._win[host] = win
        self._win.move_to_end(host)
        seen = win[1]
        if len(seen) >= cfg.max_distinct or e.ja4 in seen:
            return
        seen.add(e.ja4)
        if len(seen) < cfg.max_distinct:
            return
        sample = sorted(seen)
        self._emit(Alert(
            e.ts_ns, self.name, "ja4_diverse", Severity.LOW, host, "",
            f"{host} が、{cfg.window_s / 60:.0f} 分のあいだに {len(seen)} 種類の JA4(TLS クライアントの実装)を使いました。"
            "クライアントを使い分けるツールの可能性があります。NAT・プロキシの背後に多数の端末がある場合も出ます",
            evidence(observed=len(seen), threshold=cfg.max_distinct, unit="種類", window_s=cfg.window_s, sample=sample),
            confidence=Confidence.LOW))

    def _legacy(self, e: TlsEvent, host: str, dst: str) -> None:
        h = e.hello
        assert h is not None
        offered = [v for v in h.versions if not is_grease(v)]
        top = max(offered) if offered else h.version
        name = _VERSION_NAMES.get(top)
        if name is None:
            return
        self._emit(Alert(
            e.ts_ns, self.name, "legacy_tls", Severity.LOW, host, dst,
            f"{host} が、{name} までしか提示しない古い TLS クライアントで接続しました(宛先 {dst}、SNI {self._facts(e)['sni'] or '-'})。"
            "古い機器・ライブラリの可能性があります",
            {**self._facts(e), "version": name, **evidence(observed=top, unit="TLS の版", features={"max_offered": f"0x{top:04x}"})},
            confidence=Confidence.MEDIUM, subject=name))

    def tracked(self) -> int:
        return len(self._win) + len(self._budget) + len(self.watch)
