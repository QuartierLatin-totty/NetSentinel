"""ビーコニングの検知(フローの記録から)。

内部の機器 → 外部の同じ (アドレス, ポート, プロトコル) への接続の開始時刻を覚え、間隔がほぼ一定なら知らせる。
  * 間隔のそろい具合 = 「中央値からの絶対偏差の中央値(MAD) / 中央値」(外れ値が 1〜2 回あっても崩れない。標準偏差より頑丈)。
  * min_interval_s より近い接続は同じ「まとまり」とみなし 1 回と数える(並列接続・再試行)。
  * 内部 → 外部だけ(外部から来る定期的な接続は、スキャナ・監視サービスで、感染の兆候ではない)。
  * DNS・NTP・mDNS・DHCP などの、もともと周期的なポートは除外(設定で変えられる)。
  * 名前(TLS の SNI)ごとの組(by_name): 接続先のアドレスが変わる(CDN・ドメインを使い回す C2)ビーコンは、アドレスの組では間隔が見えない。
    ClientHello の SNI を覚えておき、同じ(機器, SNI, ポート)の接続を、2 つ以上のアドレスにわたって数える(1 つのアドレスだけなら、アドレスの組が知らせるので、重ねて知らせない)。
    ECH で隠された SNI は使わない。DNS の問い合わせの周期は、TTL で決まる周期が多すぎるので、使わない。
  * 送信バイト数のそろい具合(size_jitter): 周期に加えて、毎回ほぼ同じ大きさを送っているなら(機械的)、確信度を 1 段上げる。
正規の通信にも周期的なものは多い(OS の更新確認、メールの定期取得、死活監視)。「疑い」として出し、許可リストで運用する。
"""

from __future__ import annotations

import statistics
from collections import OrderedDict, deque
from collections.abc import Sequence

from netsentinel.core.models import Alert, Confidence, FlowRecord, Severity, TlsEvent, evidence
from netsentinel.core.models.tls_event import TLS_OK
from netsentinel.detect.base import NS, Detector, DetectContext, Emit
from netsentinel.detect.config import BeaconConfig
from netsentinel.detect.netset import ip_text

_PROTO = {6: "tcp", 17: "udp"}
_SNI_PENDING_MAX = 16384  # フローが終わるまで覚えておく、接続の名前の数
_NAME_IPS_MAX = 8  # 1 つの名前について数える、接続先のアドレスの数


class _Pair:
    __slots__ = ("alerted", "c2s", "ips", "last", "times")

    def __init__(self, maxlen: int) -> None:
        self.times: deque[int] = deque(maxlen=maxlen)
        self.c2s: deque[int] = deque(maxlen=maxlen)
        self.last = 0
        self.alerted = False  # いまの規則性について、すでに知らせた(崩れるまで、同じことを何度も知らせない)
        self.ips: set[bytes] = set()  # 名前の組だけ: この名前に接続した相手のアドレス(上限つき)


def regularity(times: list[int]) -> tuple[float, float]:
    """(間隔の中央値[秒], ばらつき)。ばらつき = MAD / 中央値。間隔が 2 個未満なら (0, inf)。"""
    if len(times) < 3:
        return 0.0, float("inf")
    gaps = [(b - a) / NS for a, b in zip(times, times[1:], strict=False)]
    med = statistics.median(gaps)
    if med <= 0:
        return 0.0, float("inf")
    mad = statistics.median(abs(g - med) for g in gaps)
    return med, mad / med


def size_spread(sizes: list[int]) -> float:
    """送信バイト数のそろい具合(MAD / 中央値)。そろっているほど小さい。判断できなければ inf。"""
    if len(sizes) < 3:
        return float("inf")
    med = statistics.median(sizes)
    if med <= 0:
        return float("inf")
    return statistics.median(abs(x - med) for x in sizes) / med


class BeaconDetector(Detector):
    name = "beacon"
    wants_flows = True

    def __init__(self, cfg: BeaconConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self.wants_tls = cfg.by_name  # 名前(SNI)ごとの組は、TLS の ClientHello から名前を知る
        self._ignore = frozenset(cfg.ignore_ports)
        self._min_gap_ns = int(cfg.min_interval_s * NS)
        self._expire_ns = int(cfg.expire_s * NS)
        self._pairs: OrderedDict[tuple[bytes, bytes, int, int], _Pair] = OrderedDict()
        self._name_pairs: OrderedDict[tuple[bytes, str, int], _Pair] = OrderedDict()
        self._sni: OrderedDict[tuple[bytes, bytes, int, int], str] = OrderedDict()  # (クライアント, サーバー, 2 つのポート) → SNI(フローが終わったら捨てる)

    # ------------------------------------------------------------ TLS(接続の名前)
    def on_tls(self, events: Sequence[TlsEvent]) -> None:
        home = self.ctx.home
        for e in events:
            if e.status != TLS_OK or e.hello is None or not e.hello.sni or e.hello.ech or e.src not in home or e.dst in home:
                continue  # ECH のときの SNI は外側の共通の名前(同じ名前に多くの別サービスが集まる)なので、使わない
            key = (e.src, e.dst, e.sport, e.dport)
            self._sni[key] = e.hello.sni.lower()[:253]
            self._sni.move_to_end(key)
            while len(self._sni) > _SNI_PENDING_MAX:
                self._sni.popitem(last=False)

    # ------------------------------------------------------------ フロー
    def on_flow(self, r: FlowRecord) -> None:
        sni = self._sni.pop((r.client_addr, r.server_addr, r.client_port, r.server_port), "") if self._sni else ""
        if r.proto not in _PROTO or r.server_port in self._ignore or r.midstream:
            return
        home = self.ctx.home
        if r.client_addr not in home or r.server_addr in home:
            return
        pair = self._step(self._pairs, (r.client_addr, r.server_addr, r.server_port, r.proto), r)
        if pair is not None and (judged := self._judge(pair, r)) is not None:
            self._alert_ip(r, pair, *judged)
        if sni and self.cfg.by_name:
            npair = self._step(self._name_pairs, (r.client_addr, sni, r.server_port), r)
            if npair is not None:
                if len(npair.ips) < _NAME_IPS_MAX:
                    npair.ips.add(r.server_addr)
                if len(npair.ips) >= 2 and (judged := self._judge(npair, r)) is not None:  # 1 つのアドレスだけなら、アドレスの組が知らせる
                    self._alert_name(r, sni, npair, *judged)

    def _step(self, table: OrderedDict, key: tuple, r: FlowRecord) -> _Pair | None:
        """組に接続を 1 回加える。新しい「まとまり」の始まりのときだけ、その組を返す(同じまとまりの続きは None)。"""
        cfg = self.cfg
        pair = table.get(key)
        if pair is None:
            if len(table) >= cfg.max_pairs:
                table.popitem(last=False)
            pair = table[key] = _Pair(cfg.max_events)
        else:
            table.move_to_end(key)
        ts = r.start_ns
        if pair.times and ts - pair.times[-1] < self._min_gap_ns:
            pair.last = max(pair.last, r.end_ns)
            return None  # 同じまとまり(順序が前後したものも、ここで捨てる)
        pair.times.append(ts)
        pair.c2s.append(r.c2s_bytes)
        pair.last = max(pair.last, r.end_ns)
        return pair

    def _judge(self, pair: _Pair, r: FlowRecord) -> tuple[float, float, float, bool] | None:
        """規則的で、まだ知らせていなければ (間隔の中央値, ばらつき, 送信サイズのばらつき, 間隔がとても揃っている) を返す。"""
        cfg = self.cfg
        if len(pair.times) < cfg.min_events:
            return None
        median, jitter = regularity(list(pair.times))
        regular = cfg.min_interval_s <= median <= cfg.max_interval_s and jitter <= cfg.max_jitter
        if not regular:
            pair.alerted = False
            return None
        if pair.alerted:
            return None
        pair.alerted = True
        return median, jitter, size_spread(list(pair.c2s)), jitter <= cfg.max_jitter / 3

    def _confidence(self, pair: _Pair, tight: bool, size_jitter: float) -> Confidence:
        cfg = self.cfg
        conf = Confidence.HIGH if tight and len(pair.times) >= cfg.min_events * 3 else Confidence.MEDIUM if tight else Confidence.LOW
        if size_jitter <= cfg.max_size_jitter and conf < Confidence.HIGH:  # 送るバイト数もそろっている(機械的)なら、1 段上げる
            conf = Confidence(int(conf) + 1)
        return conf

    def _alert_ip(self, r: FlowRecord, pair: _Pair, median: float, jitter: float, size_jitter: float, tight: bool) -> None:
        cfg = self.cfg
        src, dst = ip_text(r.client_addr), ip_text(r.server_addr)
        proto = _PROTO[r.proto]
        uniform = size_jitter <= cfg.max_size_jitter
        self._emit(Alert(
            r.start_ns, self.name, proto, Severity.MEDIUM if tight else Severity.LOW, src, dst,
            f"{src} が {dst}:{r.server_port}/{proto} へ、約 {median:g} 秒おきに規則的に接続しています"
            f"({len(pair.times)} 回、ばらつき {jitter:.0%}{'、送信サイズもほぼ一定' if uniform else ''}): ビーコニングの疑い",
            {"port": r.server_port, "events": len(pair.times), "median_interval_s": round(median, 3), "jitter": round(jitter, 4),
             "max_jitter": cfg.max_jitter, "median_c2s_bytes": int(statistics.median(pair.c2s)),
             **evidence(observed=len(pair.times), threshold=cfg.min_events, unit="回", window_s=round(pair.times[-1] / 1e9 - pair.times[0] / 1e9, 1),
                        features={"median_interval_s": round(median, 3), "jitter": round(jitter, 4), "max_jitter": cfg.max_jitter,
                                  "size_jitter": None if size_jitter == float("inf") else round(size_jitter, 4), "size_uniform": uniform})},
            confidence=self._confidence(pair, tight, size_jitter)))

    def _alert_name(self, r: FlowRecord, sni: str, pair: _Pair, median: float, jitter: float, size_jitter: float, tight: bool) -> None:
        cfg = self.cfg
        src, dst = ip_text(r.client_addr), ip_text(r.server_addr)
        uniform = size_jitter <= cfg.max_size_jitter
        n_ip = len(pair.ips)
        self._emit(Alert(
            r.start_ns, self.name, "tcp_sni", Severity.MEDIUM if tight else Severity.LOW, src, dst,
            f"{src} が {sni}(:{r.server_port}/tcp。{n_ip} 個のアドレスにわたって)へ、約 {median:g} 秒おきに規則的に接続しています"
            f"({len(pair.times)} 回、ばらつき {jitter:.0%}{'、送信サイズもほぼ一定' if uniform else ''}): ビーコニングの疑い(接続先のアドレスが変わっても、名前は同じ)",
            {"port": r.server_port, "sni": sni[:100], "addresses": n_ip, "events": len(pair.times), "median_interval_s": round(median, 3),
             "jitter": round(jitter, 4), "max_jitter": cfg.max_jitter, "median_c2s_bytes": int(statistics.median(pair.c2s)),
             **evidence(observed=len(pair.times), threshold=cfg.min_events, unit="回", window_s=round(pair.times[-1] / 1e9 - pair.times[0] / 1e9, 1),
                        features={"median_interval_s": round(median, 3), "jitter": round(jitter, 4), "max_jitter": cfg.max_jitter, "addresses": n_ip,
                                  "size_jitter": None if size_jitter == float("inf") else round(size_jitter, 4), "size_uniform": uniform})},
            confidence=self._confidence(pair, tight, size_jitter), subject=sni[:100]))

    def tick(self, now_ns: int) -> None:
        cutoff = now_ns - self._expire_ns
        for table in (self._pairs, self._name_pairs):
            while table:
                key, pair = next(iter(table.items()))
                if pair.last >= cutoff:
                    break
                del table[key]

    def tracked(self) -> int:
        return len(self._pairs) + len(self._name_pairs) + len(self._sni)
