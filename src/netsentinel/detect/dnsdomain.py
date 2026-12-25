"""登録ドメイン単位の DNS の検知(DNS トンネルと、DGA らしさ)。UDP/53 の問い合わせ・NXDOMAIN の応答から。

  dns_tunnel:   1 台の機器が、同じ登録ドメインの「違うサブドメイン」を、window_s 秒に tunnel_names 種類以上・合計 tunnel_chars 文字以上、
                しかもランダムに見える(または TXT / NULL の問い合わせが大半)名前で問い合わせている。データを名前に載せる DNS トンネルの形。
                (dns 検知器の odd_names は「1 回の名前が長い・ランダム」を数える。こちらは「同じドメインへ、違う名前を大量に」を数える。補い合う)
  dga_suspect:  1 台の機器が、dga_window_s 秒に「存在しない(NXDOMAIN)」ランダムに見える別々のドメインを dga_names 種類以上引き、
                それが、存在しなかった別々のドメインの半数以上(dga_ratio)。ドメイン生成アルゴリズム(DGA)のマルウェアの形。

限界(設計として、割り切っている):
  * 登録ドメインは、末尾 2 ラベル(co.jp のような一部は 3 ラベル)で見る簡易の判定(Public Suffix List は使わない)。珍しい公開サフィックスでは、
    別の組織のドメインが 1 つにまとまる / 分かれることがある。
  * ランダムさは、文字の並び(母音の割合・子音の連続・数字と文字の混ざり・エントロピー)で見る。英単語をつなげて作る辞書型の DGA は見抜けない。
  * CDN・ウイルス対策・RBL の名前は、ランダムなサブドメインを大量に使う正規の例が多いので、ignore_domains で除く(既定の一覧 + 設定で足す)。
  * 暗号化された DNS(DoT / DoH)の中は見えない(dns_server 検知器が、その利用自体を知らせる)。
名前は攻撃者が決められるので、状態は上限つき: 組(機器, ドメイン)の数・ドメインごとの 1024 ビットの表(名前そのものは保存しない)。
アラートには短い例を 3 件まで。**自動の遮断には結び付けない**(判断は人が行う)。
"""

from __future__ import annotations

import math
import zlib
from collections import OrderedDict, deque
from collections.abc import Sequence
from dataclasses import dataclass, field

from netsentinel.core.models import DNS_FRAGMENT, DNS_UNDECODABLE, Alert, Confidence, DnsEvent, Severity, evidence
from netsentinel.detect.base import NS, DetectContext, Detector, Emit, confidence_for
from netsentinel.detect.config import DnsDomainConfig
from netsentinel.detect.dns import entropy_bits
from netsentinel.detect.history import registered_name
from netsentinel.detect.netset import ip_text

_RCODE_NXDOMAIN = 3
_QTYPE_TXT = 16
_QTYPE_NULL = 10
_BITS = 1024  # ドメインごとの「見た名前」の表(リニアカウンティング)。数百種類まで、数%の誤差で数えられる
_SAMPLE_MAX = 3
_VOWELS = frozenset("aeiou")
_HEX = frozenset("0123456789abcdef")
_MAX_LABEL_FOR_RANDOM = 63
# 英単語(約 8 万語)の中で、ほとんど現れない 2 文字の並び(全体の 0.002% 未満)。ランダムな文字列は、これを多く含む
_RARE_BIGRAMS = frozenset(
    "bg bk bq bx bz cb cf cg cj cv cw cx dk dq dx fd fg fj fk fp fq fv fw fx fz gj gk gq gv gx gz hj hq hv hx hz jb jc jd jf jg jh jj "
    "jk jl jm jn jp jq jr js jt jv jw jx jy jz kg kj kq kx kz lj lq lz mg mj mq mx mz pj pq pv px pz qb qc qd qe qf qg qh qj qk ql qm "
    "qn qo qp qq qr qs qt qv qw qx qy qz rx sx tj tq tx uq vb vc vd vf vg vh vj vk vm vn vp vq vt vw vx vz wg wj wq wv wx wz xb xd xf "
    "xg xj xk xl xm xn xq xr xw xz yj yq yy zb zc zd zf zg zj zk zn zp zq zr zs zt zv zw zx"
    .split()
)


def looks_random(text: str, min_len: int = 8) -> bool:
    """文字列(小文字にしたラベル)が、人が付けた名前でなく、ランダムに作られたように見えるか。min_len 未満は、判断しない(False)。

    5 つの目印のうち 2 つ以上: ① 子音が 5 文字以上続く ② 母音の割合が極端(2 割未満 / 65% 超) ③ 数字と文字の切り替わりが 3 回以上
    ④ エントロピーが高い(長さに応じた下限) ⑤ 英単語にほとんど現れない 2 文字の並び(qj, xz …)が多い。
    ハイフンが多いもの(単語をつないだ名前)・punycode(xn--)は、ランダムとしない。16 進数だけの長い文字列(数字と文字の両方を含む)は、ランダムとする。
    英単語を 2 つつないだだけの名前は、見抜けない(辞書型の DGA は対象外)。
    """
    n = len(text)
    if n < min_len or n > _MAX_LABEL_FOR_RANDOM * 4 or text.startswith("xn--"):
        return False
    if text.count("-") * 10 >= n:
        return False
    letters = [c for c in text if "a" <= c <= "z"]
    if not letters:
        return n >= 12 and len(set(text)) >= 5  # 数字だけの長い名前
    if n >= 12 and all(c in _HEX for c in text):
        digits = n - len(letters)
        if digits >= 3 and len(letters) >= 3:
            return True
    score = 0
    run = best = 0
    for c in text:
        if "a" <= c <= "z" and c not in _VOWELS:
            run += 1
            best = max(best, run)
        else:
            run = 0
    if best >= 5:
        score += 1
    vr = sum(1 for c in letters if c in _VOWELS) / len(letters)
    if len(letters) >= 6 and (vr < 0.2 or vr > 0.65):
        score += 1
    flips = sum(1 for a, b in zip(text, text[1:], strict=False) if a.isdigit() != b.isdigit() and a.isalnum() and b.isalnum())
    if flips >= 3:
        score += 1
    floor = 3.0 if n < 12 else 3.2 if n < 20 else 3.4
    if entropy_bits(text) >= floor + 0.15:
        score += 1
    pairs = [a + b for a, b in zip(text, text[1:], strict=False) if a.isalpha() and b.isalpha()]
    if len(pairs) >= 6:
        rare = sum(1 for p in pairs if p in _RARE_BIGRAMS)
        if rare >= max(2, 0.15 * len(pairs)):
            score += 1
    return score >= 2


def is_hex_blob(text: str) -> bool:
    return len(text) >= 16 and all(c in _HEX for c in text)


@dataclass(slots=True)
class _Dom:
    start_ns: int
    bits: int = 0  # 見た名前の表
    new_names: int = 0  # 表に新しく入った(= 違う名前の)数
    chars: int = 0  # その名前のサブドメイン部分の文字数の合計
    random_names: int = 0
    rr_names: int = 0  # TXT / NULL の問い合わせで新しく入った数
    queries: int = 0
    samples: list = field(default_factory=list)
    server: bytes = b""


@dataclass(slots=True)
class _Nx:
    ts: deque = field(default_factory=deque)  # (ts_ns, ドメインのハッシュ, ランダムに見えるか)
    samples: list = field(default_factory=list)
    server: bytes = b""


class _Suffixes:
    """名前の末尾(ラベルの境目で)の一致。endswith にまとめて渡して、C の速さで判定する(DNS の問い合わせごとに呼ぶので)。"""

    __slots__ = ("dotted", "exact")

    def __init__(self, items: tuple[str, ...]) -> None:
        self.exact = frozenset(items)
        self.dotted = tuple("." + s for s in items)

    def __bool__(self) -> bool:
        return bool(self.exact)

    def matches(self, name: str) -> bool:
        return name in self.exact or name.endswith(self.dotted)


class DnsDomainDetector(Detector):
    name = "dns_domain"
    wants_events = True
    key_by_dst = False  # 同じ機器の同じ種類は、DNS サーバーが違っても 1 件にまとめる

    def __init__(self, cfg: DnsDomainConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self._window_ns = int(cfg.window_s * NS)
        self._dga_ns = int(cfg.dga_window_s * NS)
        self._ignore = _Suffixes(tuple(s.lower().strip(".") for s in cfg.ignore_domains if s.strip(".")))
        self._doms: OrderedDict[tuple[bytes, str], _Dom] = OrderedDict()
        self._nx: OrderedDict[bytes, _Nx] = OrderedDict()
        self.ignored = 0

    # ------------------------------------------------------------ DNS イベント
    def on_events(self, events: Sequence[DnsEvent]) -> None:
        for ev in events:
            if ev.status == DNS_FRAGMENT or ev.status == DNS_UNDECODABLE:
                continue
            if not ev.has_question:
                continue  # 切れて名前が読めなかった数は、dns 検知器が blind として数える(同じ入力を二重に数えない)
            if not ev.is_response:
                if ev.dport == 53:
                    self._on_query(ev)
            elif ev.rcode == _RCODE_NXDOMAIN and ev.sport == 53:
                self._on_nxdomain(ev)

    def _split(self, qname: str) -> tuple[str, str] | None:
        """(登録ドメイン, サブドメイン部分)。判断しない名前(除外・IP アドレスの逆引き・サブドメインなし)は None。"""
        lower = qname.lower().rstrip(".")
        if not lower or "." not in lower:
            return None
        if self._ignore and self._ignore.matches(lower):
            self.ignored += 1
            return None
        dom = registered_name(lower)
        if not dom or dom == lower:
            return (dom, "") if dom else None
        return dom, lower[: len(lower) - len(dom) - 1]

    # ------------------------------------------------------------ トンネル
    def _on_query(self, ev: DnsEvent) -> None:
        cfg = self.cfg
        if ev.src not in self.ctx.home:  # 内部の機器の問い合わせだけを見る
            return
        parts = self._split(ev.qname)
        if parts is None or not parts[1]:
            return
        dom, sub = parts
        key = (ev.src, dom)
        d = self._doms.get(key)
        if d is not None and ev.ts_ns - d.start_ns > self._window_ns:
            d = None
        if d is None:
            if key not in self._doms and len(self._doms) >= cfg.max_domains:
                self._doms.popitem(last=False)
            d = self._doms[key] = _Dom(ev.ts_ns)
        else:
            self._doms.move_to_end(key)
        d.queries += 1
        bit = 1 << (zlib.crc32(sub.encode()) % _BITS)
        if d.bits & bit:
            return
        d.bits |= bit
        d.new_names += 1
        d.chars += len(sub)
        d.server = ev.dst
        joined = sub.replace(".", "")
        if looks_random(joined, 16) or is_hex_blob(joined) or any(looks_random(lb, 12) for lb in sub.split(".")):
            d.random_names += 1
        if ev.qtype in (_QTYPE_TXT, _QTYPE_NULL):
            d.rr_names += 1
        if len(d.samples) < _SAMPLE_MAX:
            d.samples.append(ev.qname.lower()[:80])
        if d.new_names >= cfg.tunnel_names or d.rr_names >= cfg.txt_names:
            self._judge_tunnel(ev, dom, d)

    def _distinct(self, d: _Dom) -> int:
        zeros = _BITS - d.bits.bit_count()
        if zeros <= 0:
            return _BITS * 3
        return round(-_BITS * math.log(zeros / _BITS))

    def _judge_tunnel(self, ev: DnsEvent, dom: str, d: _Dom) -> None:
        cfg = self.cfg
        distinct = self._distinct(d)
        rr_ratio = d.rr_names / d.new_names if d.new_names else 0.0
        rnd_ratio = d.random_names / d.new_names if d.new_names else 0.0
        by_volume = distinct >= cfg.tunnel_names and d.chars >= cfg.tunnel_chars and rnd_ratio >= 0.5
        by_rr = d.rr_names >= cfg.txt_names and rr_ratio >= 0.5 and (rnd_ratio >= 0.3 or d.chars >= cfg.tunnel_chars // 2)
        if not (by_volume or by_rr):
            return
        why = "random_names" if by_volume else "txt_null"
        observed = distinct if by_volume else d.rr_names
        threshold = cfg.tunnel_names if by_volume else cfg.txt_names
        conf = confidence_for(observed, threshold)
        new_domain = self._new_domain(ev.src, dom, d.start_ns)
        if new_domain and conf < Confidence.HIGH:
            conf = Confidence(int(conf) + 1)
        n = observed
        self._emit(Alert(
            ev.ts_ns, self.name, "dns_tunnel", Severity.MEDIUM if n < threshold * 3 else Severity.HIGH, ip_text(ev.src), ip_text(d.server),
            f"{ip_text(ev.src)} が、同じドメイン {dom} の違う名前を {cfg.window_s:g} 秒に約 {distinct} 種類・合計 {d.chars} 文字問い合わせています"
            f"({'ランダムに見える名前が多い' if by_volume else 'TXT / NULL の問い合わせが大半'}): DNS トンネルの疑い",
            {"domain": dom, "distinct_names": distinct, "chars": d.chars, "queries": d.queries,
             **evidence(observed=observed, threshold=threshold, unit="種類" if by_volume else "件(TXT/NULL)", window_s=cfg.window_s,
                        features={"reason": why, "distinct_names": distinct, "name_chars": d.chars, "random_ratio": round(rnd_ratio, 2),
                                  "txt_null_ratio": round(rr_ratio, 2), "new_domain": new_domain},
                        sample=list(d.samples))},
            confidence=conf, subject=dom))
        d.start_ns = ev.ts_ns  # 次の窓から数え直す(続いていれば、cooldown のあとにまた出る)
        d.bits = d.new_names = d.chars = d.random_names = d.rr_names = d.queries = 0
        d.samples = []

    def _new_domain(self, client: bytes, dom: str, window_start_ns: int) -> bool:
        """学習を終えたホストにとって、このドメインが、この窓の前には記録に無かったか(判断できなければ False)。"""
        h = self.ctx.history
        if h is None:
            return False
        host = ip_text(client)
        if not h.learned(host, window_start_ns):
            return False
        seen = h.seen.get(host, "name", dom)
        return seen is None or seen[0] >= window_start_ns - self._window_ns

    # ------------------------------------------------------------ DGA らしさ
    def _on_nxdomain(self, ev: DnsEvent) -> None:
        cfg = self.cfg
        client = ev.dst
        if client not in self.ctx.home:
            return
        lower = ev.qname.lower().rstrip(".")
        if not lower or "." not in lower or (self._ignore and self._ignore.matches(lower)):
            return
        dom = registered_name(lower)
        if not dom:
            return
        sld = dom.split(".")[0]
        c = self._nx.get(client)
        if c is None:
            if len(self._nx) >= cfg.max_clients:
                self._nx.popitem(last=False)
            c = self._nx[client] = _Nx()
        else:
            self._nx.move_to_end(client)
        c.server = ev.src
        cutoff = ev.ts_ns - self._dga_ns
        while c.ts and c.ts[0][0] < cutoff:
            c.ts.popleft()
        rnd = looks_random(sld, 8)
        c.ts.append((ev.ts_ns, zlib.crc32(dom.encode()), rnd))
        if len(c.ts) > cfg.dga_names * 16:
            c.ts.popleft()
        if rnd:
            c.samples.append(dom[:60])
            del c.samples[:-_SAMPLE_MAX]
        distinct: dict[int, bool] = {}
        for _t, h, r in c.ts:
            distinct[h] = r
        rand = sum(1 for r in distinct.values() if r)
        if rand < cfg.dga_names or rand < len(distinct) * cfg.dga_ratio:
            return
        self._emit(Alert(
            ev.ts_ns, self.name, "dga_suspect", Severity.MEDIUM if rand < cfg.dga_names * 3 else Severity.HIGH, ip_text(client), ip_text(c.server),
            f"{ip_text(client)} が、存在しない(NXDOMAIN)ランダムに見えるドメインを {cfg.dga_window_s:g} 秒に {rand} 種類引いています"
            f"(存在しなかった {len(distinct)} 種類のうち): DGA 型のマルウェアの疑い",
            {"random_domains": rand, "nx_domains": len(distinct),
             **evidence(observed=rand, threshold=cfg.dga_names, unit="種類", window_s=cfg.dga_window_s,
                        features={"random_domains": rand, "nx_domains": len(distinct), "random_ratio": round(rand / len(distinct), 2)},
                        sample=list(c.samples))},
            confidence=confidence_for(rand, cfg.dga_names), subject=ip_text(client)))
        c.ts.clear()

    # ------------------------------------------------------------ 時間の経過・状態
    def tick(self, now_ns: int) -> None:
        cutoff = now_ns - self._window_ns
        while self._doms:
            key, d = next(iter(self._doms.items()))
            if d.start_ns >= cutoff:
                break
            del self._doms[key]
        cutoff = now_ns - self._dga_ns
        while self._nx:
            key, c = next(iter(self._nx.items()))
            if c.ts and c.ts[-1][0] >= cutoff:
                break
            del self._nx[key]

    def tracked(self) -> int:
        return len(self._doms) + len(self._nx)
