"""履歴: 「初めて」の記録(SeenStore)と、ホストごとの 1 時間の要約(HourlyBaseline)。Step 18。

入力は、**フローの終了(FlowRecord)と DNS の問い合わせ(DnsEvent)だけ**。パケットごとの処理は増やさない。
どちらも、内部ホスト(`home`)ごとに数える。LAN の中どうし・外部どうしのフローは使わない。

  * 「初めて」: (ホスト, 種類, 値) → 初めて見た時刻・最後に見た時刻。種類は
      host(そのホストを初めて見た = 学習の起点) / peer(外部の相手の IP) / port(接続先のポート "443/tcp") /
      name(DNS の名前。**成功した応答**(NOERROR)の登録ドメインだけ) / ja4(TLS クライアントの JA4。Step 20) /
      tls(そのホストの ClientHello を初めて見た時刻。JA4 の「初めて」の学習の起点: TLS の記録が無い古い DB からの更新直後に、全ての JA4 が「初めて」にならないように)。
    peer と port は、**内部から始めて、相手が応答した**フローだけ(スキャンの相手・応答の無い接続で、記録が埋まらないように)。
    外から来る相手は記録しない(スキャンしてきた相手が、スキャン中に「知っている相手」になってしまうため)。
  * 基準線: ホストごとの 1 時間の「外部へ送ったバイト数」と「接続した外部アドレスの数」。完了した時間を window_hours まで覚え、
    通信のあった時間の中央値と MAD から、しきい値を作る(検知は baseline.py)。

守ること(攻撃者は、相手・名前を好きなだけ作れる):
  * メモリは上限つき: 全体 max_entries、1 ホスト max_per_host、1 時間の接続先の数えは全体で max_peer_entries。
  * 時間はフロー・DNS の時刻だけ(壁時計を読まない)。DB に書くのは別スレッド(StorageWriter)で、ここは書く行を渡すだけ。
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Iterable, Sequence
from typing import NamedTuple

from netsentinel.core.models import SEEN_KINDS, DnsEvent, FlowRecord, HostHourRow, SeenRow, TlsEvent, TlsRow
from netsentinel.core.models.tls_event import TLS_OK
from netsentinel.detect.config import BaselineConfig, HistoryConfig, TlsConfig
from netsentinel.detect.netset import HomeNets, IpSet, ip_text
from netsentinel.detect.tls_history import TlsStore

_NS = 1_000_000_000
_HOUR = 3600
_REFRESH_S = 3600  # 最後に見た時刻は、保存済みの値より 1 時間以上進んだときだけ書き直す(DB への書き込みを減らす)
_SECOND_LEVEL = frozenset({"co", "com", "ne", "or", "ac", "go", "gr", "ed", "org", "net", "gov", "edu", "ad", "lg"})
_TEXT_CACHE_MAX = 4096


def registered_name(qname: str) -> str:
    """DNS の名前から、記録する単位(登録ドメイン)を取り出す。"a.b.example.com" → "example.com"、"x.example.co.jp" → "example.co.jp"。
    公開サフィックス一覧は持たない(依存を増やさない)ので、"co.jp" のような 2 階層の一般的な形だけを特別に扱う。IP アドレスの形・空は "" を返す。"""
    name = qname.strip().rstrip(".").lower()
    if not name or len(name) > 253:
        return ""
    labels = name.split(".")
    if len(labels) < 2 or all(part.isdigit() for part in labels):
        return ""
    keep = 3 if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 2
    return ".".join(labels[-keep:])


_M32 = 0xFFFFFFFF


def _pack(first: int, last: int, saved: int) -> int:
    return (first << 64) | (last << 32) | saved


class SeenStore:
    """(ホスト, 種類, 値) → 1 つの整数に詰めた (最初, 最後, 保存済みの最後)(それぞれ 32 ビットの秒。0 = 未保存)。最後に見た時刻が古いものから忘れる(LRU)。

    値を可変の list ではなく整数にするのは、メモリを減らすのと、Python の循環参照の回収(GC)が、覚えている件数に比例して遅くならないようにするため
    (list は GC の対象で、10 万件あると、そのたびに全部を調べる)。
    """

    def __init__(self, max_entries: int, max_per_host: int) -> None:
        self.max_entries, self.max_per_host = max_entries, max_per_host
        self._d: OrderedDict[tuple[str, str, str], int] = OrderedDict()
        self._per_host: dict[str, int] = {}
        self._dirty: dict[tuple[str, str, str], None] = {}
        self.hosts: dict[str, int] = {}  # kind が "host" の記録だけの、ホスト → 最初に見た時刻(秒)。画面用の集計を速くするための写し
        self.evicted = 0  # 上限で忘れた記録の累計
        self.refused = 0  # 1 ホストの上限で、記録しなかった数

    def __len__(self) -> int:
        return len(self._d)

    def note(self, host: str, kind: str, value: str, ts_ns: int) -> bool:
        """見たことを記録する。**初めてなら True**(上限で記録できなかったときは False: 「初めて」とは言わない)。"""
        key = (host, kind, value)
        ts = min(max(ts_ns // _NS, 0), _M32)
        v = self._d.get(key)
        if v is not None:
            last = (v >> 32) & _M32
            if ts > last:
                last = ts
                v = (v & ~(_M32 << 32)) | (last << 32)
                self._d[key] = v
            self._d.move_to_end(key)
            if last - (v & _M32) >= _REFRESH_S and key not in self._dirty:
                self._mark(key)
            return False
        if self._per_host.get(host, 0) >= self.max_per_host:
            self.refused += 1
            return False
        self._d[key] = _pack(ts, ts, 0)
        self._per_host[host] = self._per_host.get(host, 0) + 1
        if kind == "host":
            self.hosts[host] = ts
        self._mark(key)
        if len(self._d) > self.max_entries:
            self._evict()
        return True

    def get(self, host: str, kind: str, value: str) -> tuple[int, int] | None:
        """(最初, 最後) を ns で。無ければ None。"""
        v = self._d.get((host, kind, value))
        return None if v is None else ((v >> 64) * _NS, ((v >> 32) & _M32) * _NS)

    def saturated(self, host: str) -> bool:
        """そのホストが 1 ホストの上限に達していて、これ以上は記録できない(「記録が無い」ことが「初めて」を意味しない)。"""
        return self._per_host.get(host, 0) >= self.max_per_host

    def _mark(self, key: tuple[str, str, str]) -> None:
        if len(self._dirty) >= self.max_entries:  # DB が遅れていても、保存待ちの一覧が上限を超えない(古い方を諦める)
            self._dirty.pop(next(iter(self._dirty)))
        self._dirty[key] = None

    def _evict(self) -> None:
        key, _ = self._d.popitem(last=False)
        host = key[0]
        if key[1] == "host":
            self.hosts.pop(host, None)
        n = self._per_host.get(host, 1) - 1
        if n > 0:
            self._per_host[host] = n
        else:
            self._per_host.pop(host, None)
        self._dirty.pop(key, None)
        self.evicted += 1

    def load(self, rows: Iterable[SeenRow]) -> int:
        """DB から読み込む(last_ns の新しい順に渡すこと。古い方が、上限で落ちる)。保存済みとして扱う(すぐには書き戻さない)。"""
        loaded = 0
        for r in reversed(list(rows)):  # 古いものから入れて、新しいものが LRU の末尾に来るように
            key = (r.host, r.kind, r.value)
            if key in self._d:
                continue
            if self._per_host.get(r.host, 0) >= self.max_per_host:
                continue
            first, last = min(max(r.first_ns // _NS, 0), _M32), min(max(r.last_ns // _NS, 0), _M32)
            self._d[key] = _pack(first, last, last)
            self._per_host[r.host] = self._per_host.get(r.host, 0) + 1
            if r.kind == "host":
                self.hosts[r.host] = first
            loaded += 1
            if len(self._d) > self.max_entries:
                self._evict()
        return loaded

    def take_dirty(self, limit: int = 5000) -> list[SeenRow]:
        """保存していない・保存から 1 時間以上たった記録を、最大 limit 件取り出す(取り出したものは、保存済みとして扱う)。"""
        out: list[SeenRow] = []
        while self._dirty and len(out) < limit:
            key = next(iter(self._dirty))
            del self._dirty[key]
            v = self._d.get(key)
            if v is None:
                continue
            first, last = v >> 64, (v >> 32) & _M32
            self._d[key] = _pack(first, last, last)  # 既存のキーへの代入は、LRU の順序を変えない
            out.append(SeenRow(key[0], key[1], key[2], first * _NS, last * _NS))
        return out

    def pending(self) -> int:
        return len(self._dirty)

    def count_host(self, host: str) -> int:
        return self._per_host.get(host, 0)


class _Hour:
    __slots__ = ("base_out", "base_peers", "capped", "hour", "out", "peers")

    def __init__(self, hour: int, out: int = 0, base_peers: int = 0) -> None:
        self.hour = hour
        self.out = out
        self.peers: set[bytes] = set()
        self.base_peers = base_peers  # 再起動の前に、この時間に数えていた接続先の数(下限として使う)
        self.capped = False

    def peer_count(self) -> int:
        return max(len(self.peers), self.base_peers)


class Limits(NamedTuple):
    """ホストの基準線(完了した時間の統計)と、そこから出したしきい値。"""

    samples: int
    median_out: float
    mad_out: float
    median_peers: float
    mad_peers: float
    out_threshold: float
    peers_threshold: float


def median(values: Sequence[float]) -> float:
    s = sorted(values)
    n = len(s)
    if n == 0:
        return 0.0
    mid = n // 2
    return float(s[mid]) if n % 2 else (s[mid - 1] + s[mid]) / 2


def mad(values: Sequence[float], med: float | None = None) -> float:
    """中央値からのずれの絶対値の中央値(外れ値に強い「ばらつき」)。正規分布なら × 1.4826 が標準偏差に相当する。"""
    m = median(values) if med is None else med
    return median([abs(v - m) for v in values])


def threshold(med: float, spread: float, k: float, ratio: float, floor: float) -> float:
    return max(med + k * 1.4826 * spread, med * ratio, float(floor))


class HourlyBaseline:
    def __init__(self, cfg: BaselineConfig) -> None:
        self.cfg = cfg
        self._cur: dict[str, _Hour] = {}
        self._hist: dict[str, deque[HostHourRow]] = {}
        self._limits: dict[str, tuple[tuple[int, int], Limits | None]] = {}
        self._dirty_hours: dict[tuple[str, int], HostHourRow] = {}
        self._cur_dirty: set[str] = set()
        self._peer_entries = 0
        self.overflow_hosts = 0
        self.peers_capped = 0

    def hosts(self) -> int:
        return len(set(self._cur) | set(self._hist))

    def tracked(self) -> int:
        return len(self._cur) + sum(len(d) for d in self._hist.values())

    def load(self, rows: Iterable[HostHourRow]) -> int:
        """DB から読み込む(hour_s の昇順)。最後の時間が、起動したときの時間と同じなら、add() がそこから続きを数える。"""
        n = 0
        for r in rows:
            d = self._hist.get(r.host)
            if d is None:
                if len(self._hist) >= self.cfg.max_hosts:
                    continue
                d = self._hist[r.host] = deque(maxlen=self.cfg.window_hours)
            if d and d[-1].hour_s >= r.hour_s:
                continue
            d.append(r)
            n += 1
        return n

    def add(self, host: str, ts_ns: int, out_bytes: int, peer: bytes | None) -> _Hour | None:
        """内部 → 外部のバイト数と、(内部から始めた通信の)外部の相手を、そのホストのいまの 1 時間に足す。いまの 1 時間を返す(host が多すぎれば None)。"""
        hour = ts_ns // _NS // _HOUR * _HOUR
        cur = self._cur.get(host)
        if cur is None:
            if host not in self._hist and len(self._cur) + len(self._hist) >= self.cfg.max_hosts:
                self.overflow_hosts += 1
                return None
            cur = self._start(host, hour)
        elif hour > cur.hour:
            self._finish(host, cur)
            cur = self._start(host, hour)
        # hour < cur.hour(順序の乱れ): いまの時間に数える(過去の時間を開き直さない)
        cur.out += out_bytes
        if peer is not None and peer not in cur.peers:
            if self._peer_entries < self.cfg.max_peer_entries:
                cur.peers.add(peer)
                self._peer_entries += 1
            else:
                cur.capped = True
                self.peers_capped += 1
        self._cur_dirty.add(host)
        return cur

    def _start(self, host: str, hour: int) -> _Hour:
        d = self._hist.get(host)
        if d is not None and d and d[-1].hour_s == hour:  # 再起動の前に、この時間を途中まで数えていた: そこから続ける
            last = d.pop()
            cur = _Hour(hour, last.ext_out, last.peers)
        else:
            cur = _Hour(hour)
        self._cur[host] = cur
        return cur

    def _finish(self, host: str, cur: _Hour) -> None:
        self._peer_entries -= len(cur.peers)
        row = HostHourRow(host, cur.hour, cur.out, cur.peer_count())
        d = self._hist.get(host)
        if d is None:
            d = self._hist[host] = deque(maxlen=self.cfg.window_hours)
        d.append(row)
        self._dirty_hours[(host, cur.hour)] = row
        self._cur_dirty.discard(host)
        del self._cur[host]

    def current(self, host: str) -> tuple[int, int] | None:
        """いまの 1 時間の (送信バイト数, 接続先の数)。"""
        cur = self._cur.get(host)
        return None if cur is None else (cur.out, cur.peer_count())

    def limits(self, host: str, now_ns: int) -> Limits | None:
        """完了した時間(window_hours 以内)が min_samples 以上あれば、しきい値。履歴が変わらない間は、計算し直さない。"""
        d = self._hist.get(host)
        if not d:
            return None
        key = (len(d), d[-1].hour_s)
        hit = self._limits.get(host)
        if hit is not None and hit[0] == key:
            return hit[1]
        cfg = self.cfg
        oldest = now_ns // _NS // _HOUR * _HOUR - cfg.window_hours * _HOUR
        rows = [r for r in d if r.hour_s > oldest]
        out: Limits | None = None
        if len(rows) >= cfg.min_samples:
            outs, peers = [float(r.ext_out) for r in rows], [float(r.peers) for r in rows]
            mo, mp = median(outs), median(peers)
            so, sp = mad(outs, mo), mad(peers, mp)
            out = Limits(len(rows), mo, so, mp, sp, threshold(mo, so, cfg.k_mad, cfg.min_ratio, cfg.min_bytes_out),
                         threshold(mp, sp, cfg.k_mad, cfg.min_ratio, cfg.min_peers))
        if len(self._limits) >= self.cfg.max_hosts * 2:
            self._limits.clear()
        self._limits[host] = (key, out)
        return out

    def take_dirty(self) -> list[HostHourRow]:
        """保存していない 1 時間の要約(完了したもの + いま数えているもの)を取り出す。"""
        rows = list(self._dirty_hours.values())
        self._dirty_hours.clear()
        for host in self._cur_dirty:
            cur = self._cur.get(host)
            if cur is not None:
                rows.append(HostHourRow(host, cur.hour, cur.out, cur.peer_count()))
        self._cur_dirty.clear()
        return rows


class FlowUpdate(NamedTuple):
    """1 つのフローを履歴に入れた結果(基準線の検知器が使う)。"""

    host: str
    ts_ns: int
    out: int  # いまの 1 時間の外部への送信バイト数
    peers: int  # いまの 1 時間の外部の接続先の数


class HostHistory:
    """SeenStore と HourlyBaseline をまとめた、エンジンが持つ 1 つの窓口。"""

    def __init__(self, cfg: HistoryConfig, baseline: BaselineConfig | None, home: IpSet | HomeNets, tls: TlsConfig | None = None) -> None:
        self.cfg = cfg
        tcfg = tls or TlsConfig()
        self.seen = SeenStore(cfg.max_entries, cfg.max_per_host)
        self.tls = TlsStore(tcfg.max_entries, tcfg.max_per_host)
        self.baseline = HourlyBaseline(baseline) if baseline is not None and baseline.enabled else None
        self._home = home
        self._text: dict[bytes, str] = {}
        self._learn_ns = int(cfg.learning_hours * _HOUR * _NS)

    def _addr(self, packed: bytes) -> str:
        t = self._text.get(packed)
        if t is None:
            if len(self._text) >= _TEXT_CACHE_MAX:
                self._text.clear()
            t = self._text[packed] = ip_text(packed)
        return t

    # ------------------------------------------------------------ 入力
    def on_flow(self, r: FlowRecord) -> FlowUpdate | None:
        home = self._home
        c_home, s_home = r.client_addr in home, r.server_addr in home
        if c_home == s_home or r.proto not in (6, 17):  # LAN の中・外部どうし・TCP/UDP 以外は使わない
            return None
        initiated = c_home  # 内部が始めた通信
        if initiated:
            host_b, peer_b, out = r.client_addr, r.server_addr, r.c2s_bytes
        else:
            host_b, peer_b, out = r.server_addr, r.client_addr, r.s2c_bytes
        if is_special_addr(peer_b):
            return None
        host = self._addr(host_b)
        if not host:
            return None
        ts = r.end_ns
        self.seen.note(host, "host", "", r.start_ns)
        if initiated and r.answered:
            self.seen.note(host, "peer", self._addr(peer_b), ts)
            self.seen.note(host, "port", f"{r.server_port}/{'tcp' if r.proto == 6 else 'udp'}", ts)
        if self.baseline is None:
            return None
        cur = self.baseline.add(host, ts, out, peer_b if initiated else None)
        return None if cur is None else FlowUpdate(host, ts, cur.out, cur.peer_count())

    def on_dns(self, events: Iterable[DnsEvent]) -> None:
        """DNS の**成功した応答**(NOERROR)から、問い合わせた内部ホストと名前を記録する。NXDOMAIN の洪水(DGA など)で、記録を埋めさせない。
        あわせて、内部ホストが外部の DNS サーバー(宛先ポート 53)に出した問い合わせから、使っているサーバーを記録する(dnssrv)。"""
        home = self._home
        for e in events:
            if not e.is_response:
                if e.status == 0 and e.has_question and e.dport == 53 and e.src in home and e.dst not in home and not is_special_addr(e.dst):
                    host, srv = self._addr(e.src), self._addr(e.dst)
                    if host and srv:
                        self.seen.note(host, "host", "", e.ts_ns)
                        self.seen.note(host, "dns", "", e.ts_ns)
                        self.seen.note(host, "dnssrv", srv, e.ts_ns)
                continue
            if e.rcode != 0 or not e.qname or e.dst not in home:
                continue
            name = registered_name(e.qname)
            if name:
                host = self._addr(e.dst)
                if host:
                    self.seen.note(host, "name", name, e.ts_ns)

    def on_tls(self, events: Iterable[TlsEvent]) -> None:
        """読めた ClientHello(内部ホスト → 外部)から、JA4・SNI・宛先を記録する。検知器のあとに呼ぶ(いまの接続自身で、JA4 が「知っているもの」にならないように)。"""
        home = self._home
        for e in events:
            if e.status != TLS_OK or e.hello is None or not e.ja4 or e.src not in home or e.dst in home or is_special_addr(e.dst):
                continue
            host, dst = self._addr(e.src), self._addr(e.dst)
            if not host or not dst:
                continue
            self.seen.note(host, "host", "", e.ts_ns)
            self.seen.note(host, "tls", "", e.ts_ns)
            self.seen.note(host, "ja4", e.ja4, e.ts_ns)
            self.tls.note(host, e.ja4, e.hello.sni.lower(), dst, e.ts_ns)

    # ------------------------------------------------------------ 参照
    def kind_novelty(self, host: str, clock: str, kind: str, value: str, now_ns: int) -> str:
        """内部ホストが使った(kind, value)について: "new"(clock の記録を見始めてから learning_hours 時間たったホストにとって初めて)/ "known" /
        "learning"(見始めて間もない・記録が無い)/ "unknown"(そのホストの記録が上限に達していて、判断できない)。
        clock は、その種類の記録を最初に見た時刻を持つ kind(JA4 なら "tls")。履歴の無い古い DB から上げた直後に、「初めて」を乱発しないための起点。"""
        first = self.seen.get(host, clock, "")
        if first is None or first[0] + self._learn_ns > now_ns:
            return "learning"
        if self.seen.get(host, kind, value) is not None:
            return "known"
        return "unknown" if self.seen.saturated(host) else "new"

    def ja4_novelty(self, host: str, ja4: str, now_ns: int) -> str:
        """内部ホストが使った JA4 について: "new_ja4" / "known_ja4" / "learning" / "unknown"(意味は kind_novelty と同じ)。"""
        r = self.kind_novelty(host, "tls", "ja4", ja4, now_ns)
        return {"new": "new_ja4", "known": "known_ja4"}.get(r, r)

    def dns_server_novelty(self, host: str, server: str, now_ns: int) -> str:
        """内部ホストが問い合わせた外部の DNS サーバーについて: "new_server" / "known_server" / "learning" / "unknown"。"""
        r = self.kind_novelty(host, "dns", "dnssrv", server, now_ns)
        return {"new": "new_server", "known": "known_server"}.get(r, r)

    def learning_left_s(self, host: str, now_ns: int) -> float | None:
        """学習の残り秒数(0 = 終わった)。そのホストを、まだ見ていなければ None。"""
        first = self.seen.get(host, "host", "")
        if first is None:
            return None
        return max(0.0, (first[0] + self._learn_ns - now_ns) / _NS)

    def learned(self, host: str, now_ns: int) -> bool:
        left = self.learning_left_s(host, now_ns)
        return left is not None and left <= 0

    def peer_novelty(self, host: str, peer: str, now_ns: int) -> str:
        """内部ホスト → 外部の相手の接続について: "new_peer"(学習を終えたホストにとって初めて)/ "known_peer" / "learning"(学習中で判断しない)/
        "unknown"(そのホストの記録が上限に達していて、判断できない)。"""
        left = self.learning_left_s(host, now_ns)
        if left is None or left > 0:
            return "learning"
        if self.seen.get(host, "peer", peer) is not None:
            return "known_peer"
        return "unknown" if self.seen.saturated(host) else "new_peer"

    def learning_summary(self, now_ns: int) -> dict[str, int]:
        """画面用: ホストの数、学習中のホストの数、学習の残り(最大、秒)。"""
        learning = 0
        left_max = 0.0
        for first in self.seen.hosts.values():
            left = max(0.0, (first * _NS + self._learn_ns - now_ns) / _NS)
            if left > 0:
                learning += 1
                left_max = max(left_max, left)
        hosts = len(self.seen.hosts)
        return {"hosts": hosts, "learning": learning, "learning_left_s": int(left_max)}

    # ------------------------------------------------------------ 保存
    def load(self, seen: Iterable[SeenRow], hours: Iterable[HostHourRow]) -> tuple[int, int]:
        n = self.seen.load(seen)
        h = self.baseline.load(hours) if self.baseline is not None else 0
        return n, h

    def load_tls(self, rows: Iterable[TlsRow]) -> int:
        return self.tls.load(rows)

    def take_dirty_tls(self, limit: int = 5000) -> list[TlsRow]:
        return self.tls.take_dirty(limit)

    def take_dirty(self, limit: int = 5000) -> tuple[list[SeenRow], list[HostHourRow]]:
        return self.seen.take_dirty(limit), (self.baseline.take_dirty() if self.baseline is not None else [])

    def tracked(self) -> int:
        return len(self.seen) + len(self.tls) + (self.baseline.tracked() if self.baseline is not None else 0)


def is_special_addr(addr: bytes) -> bool:
    """マルチキャスト・ブロードキャスト・未指定は、「相手」として数えない。"""
    if len(addr) == 4:
        return addr[0] >= 224 or addr[0] == 0
    if len(addr) == 16:
        if addr[:12] == b"\x00" * 10 + b"\xff\xff":
            return addr[12] >= 224 or addr[12] == 0
        return addr[0] == 0xFF or addr == b"\x00" * 16
    return True
