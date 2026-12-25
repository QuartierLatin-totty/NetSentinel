"""DNS の使い方の変化の検知: 想定外の DNS サーバー・DoT・DoH。

  dns_server_new:        学習を終えた内部ホストが、初めての外部の DNS サーバー(宛先ポート 53)に問い合わせた(LOW)。
  dns_server_unexpected: expected_servers を決めてあるとき、そこに無いサーバー(内部も含む)に問い合わせた(MEDIUM。決めたのは利用者なので、確信度は高い)。
  dot_use:               内部ホストが、外部へ 853/tcp の TLS(DoT)をはじめた(LOW)。
  doh_use:               内部ホストが、DoH を提供する既知の事業者の名前(SNI)へ TLS をはじめた(LOW)。

DoT / DoH は中身が見えず、dns / dns_domain 検知器の目をすり抜ける(ブラウザの既定で使われることも多い)。ここは「暗号化された DNS を使っている」という**事実**を、
見える形にするためのもので、悪性とは言わない。DoH は SNI が見えるときだけ(ECH を使うと見えない)・一覧にある事業者だけ(自前の DoH サーバーは見つけられない)。
**自動の対応には結び付けない**。状態は、同じ(機器, 相手)を cooldown のあいだ繰り返し数えないための、上限つきの記憶だけ。
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Sequence

from netsentinel.core.models import Alert, Confidence, DnsEvent, Severity, TlsEvent, evidence
from netsentinel.core.models.flow import FlowRecord
from netsentinel.core.models.tls_event import TLS_OK
from netsentinel.detect.base import NS, DetectContext, Detector, Emit
from netsentinel.detect.config import _DOH_NAMES, DnsServerConfig
from netsentinel.detect.history import is_special_addr
from netsentinel.detect.netset import ip_text, parse_set

_DOT_PORT = 853
_PROTO_TCP = 6


class DnsServerDetector(Detector):
    name = "dns_server"
    wants_events = True
    wants_tls = True
    wants_flows = True  # DoT: ClientHello が読めなかった(途中から・切れている)ときの備え。同じ(機器, 相手)は 1 件にまとまる

    def __init__(self, cfg: DnsServerConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self._expected = parse_set(cfg.expected_servers) if cfg.expected_servers else None
        self._doh = tuple(dict.fromkeys(n.strip().strip(".").lower() for n in (*_DOH_NAMES, *cfg.doh_names)))
        self._reported: OrderedDict[tuple[str, bytes, bytes], int] = OrderedDict()  # (種類, 機器, 相手) → 報告した時刻

    # ------------------------------------------------------------ 共通
    def _fresh(self, kind: str, host: bytes, peer: bytes, ts_ns: int) -> bool:
        """cooldown のあいだに、同じ(種類, 機器, 相手)を報告していなければ True(して、覚える)。"""
        key = (kind, host, peer)
        last = self._reported.get(key)
        if last is not None and ts_ns - last < int(self.cfg.cooldown_s * NS):
            self._reported.move_to_end(key)
            return False
        self._reported[key] = ts_ns
        self._reported.move_to_end(key)
        while len(self._reported) > self.cfg.max_reported:
            self._reported.popitem(last=False)
        return True

    # ------------------------------------------------------------ DNS サーバー(UDP/53 の問い合わせ)
    def on_events(self, events: Sequence[DnsEvent]) -> None:
        cfg = self.cfg
        home = self.ctx.home
        expected = self._expected
        for e in events:
            if e.is_response or e.status != 0 or not e.has_question or e.dport != 53 or e.src not in home or is_special_addr(e.dst):
                continue
            if expected is not None:
                if e.dst in expected or not self._fresh("unexpected", e.src, e.dst, e.ts_ns):
                    continue
                self._emit_unexpected(e)
                continue
            if not cfg.new or e.dst in home or self.ctx.history is None:
                continue
            host, srv = ip_text(e.src), ip_text(e.dst)
            novelty = self.ctx.history.dns_server_novelty(host, srv, e.ts_ns)
            if novelty == "new_server" and self._fresh("new", e.src, e.dst, e.ts_ns):
                self._emit(Alert(
                    e.ts_ns, self.name, "dns_server_new", Severity.LOW, host, srv,
                    f"{host} が、これまでに使っていなかった外部の DNS サーバー {srv} に問い合わせました(学習を終えた機器にとって初めて)",
                    {"server": srv, **evidence(features={"novelty": novelty, "qtype": e.qtype}, sample=[e.qname.lower()[:80]] if e.qname else None)},
                    confidence=Confidence.LOW, subject=srv))

    def _emit_unexpected(self, e: DnsEvent) -> None:
        host, srv = ip_text(e.src), ip_text(e.dst)
        self._emit(Alert(
            e.ts_ns, self.name, "dns_server_unexpected", Severity.MEDIUM, host, srv,
            f"{host} が、想定していない DNS サーバー {srv} に問い合わせました(expected_servers に無い相手)",
            {"server": srv, **evidence(features={"expected_servers": len(self.cfg.expected_servers), "qtype": e.qtype},
                                       sample=[e.qname.lower()[:80]] if e.qname else None)},
            confidence=Confidence.HIGH, subject=srv))

    # ------------------------------------------------------------ DoT / DoH
    def on_tls(self, events: Sequence[TlsEvent]) -> None:
        cfg = self.cfg
        home = self.ctx.home
        for e in events:
            if e.src not in home or e.dst in home or is_special_addr(e.dst):
                continue
            if cfg.dot and e.dport == _DOT_PORT:
                self._dot(e.ts_ns, e.src, e.dst, "tls" if e.status == TLS_OK else "tls_unreadable")
            if cfg.doh and e.status == TLS_OK and e.hello is not None and e.hello.sni:
                name = self._doh_provider(e.hello.sni)
                if name and self._fresh("doh", e.src, name.encode(), e.ts_ns):
                    host, srv = ip_text(e.src), ip_text(e.dst)
                    self._emit(Alert(
                        e.ts_ns, self.name, "doh_use", Severity.LOW, host, srv,
                        f"{host} が、DoH(HTTPS 上の暗号化された DNS)を提供する事業者 {name} への TLS 接続をはじめました。この経由の DNS は、中身が見えません",
                        {"provider": name, "sni": e.hello.sni.lower()[:80],
                         **evidence(features={"provider": name, "ech": e.hello.ech})},
                        confidence=Confidence.MEDIUM if not e.hello.ech else Confidence.LOW, subject=name))

    def on_flow(self, r: FlowRecord) -> None:
        if not self.cfg.dot or r.proto != _PROTO_TCP or r.server_port != _DOT_PORT or not r.answered:
            return
        home = self.ctx.home
        if r.client_addr in home and r.server_addr not in home and not is_special_addr(r.server_addr):
            self._dot(r.start_ns, r.client_addr, r.server_addr, "flow")

    def _dot(self, ts_ns: int, src: bytes, dst: bytes, how: str) -> None:
        if not self._fresh("dot", src, dst, ts_ns):
            return
        host, srv = ip_text(src), ip_text(dst)
        self._emit(Alert(
            ts_ns, self.name, "dot_use", Severity.LOW, host, srv,
            f"{host} が、外部の {srv} へ DoT(853/tcp の暗号化された DNS)で接続しました。この経由の DNS は、中身が見えません",
            {"server": srv, **evidence(features={"seen_as": how})},
            confidence=Confidence.MEDIUM if how == "tls" else Confidence.LOW, subject=srv))

    def _doh_provider(self, sni: str) -> str:
        n = sni.lower().rstrip(".")
        for p in self._doh:
            if n == p or n.endswith("." + p):
                return p
        return ""

    def tracked(self) -> int:
        return len(self._reported)
