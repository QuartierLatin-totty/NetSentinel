"""TLS クライアントの記録: 内部ホストごとの (JA4, SNI, 宛先) と、JA4 ごとの「使ったホストの数」。Step 20。

入力は TlsEvent(ClientHello が読めたもの)だけ。パケットごとの処理は増えない(ClientHello は接続ごとに 1 個)。
  * TlsStore: (ホスト, JA4, SNI, 宛先) → 初めて・最後に見た時刻と回数。**ホストごとに max_per_host 件まで**(超えたら、そのホストの
    いちばん古いものを忘れる)・全体で max_entries 件まで(超えたら、いちばん長く更新の無いホストの、いちばん古いものを忘れる)。
    SNI・宛先は攻撃者が好きなだけ作れるので、増えても上限で止まる。値は整数に詰める(GC の負荷を、覚える件数に比例させない)。
  * JA4 → ホストの集合: 「このネットワークで、この JA4 を使ったのは 1 台だけ」という言い方のための数え。JA4 の種類・1 つあたりのホスト数に上限があり、
    上限で数えられなくなったら**「分からない」を返す**(珍しいと決めつけない)。
  * 保存は SeenStore と同じ考え方: 新しい行・保存から 1 時間以上進んだ行だけを、保存待ちにする。DB には書かない(書く行を渡すだけ)。
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable

from netsentinel.core.models import TlsRow

_NS = 1_000_000_000
_M32 = 0xFFFFFFFF
_REFRESH_S = 3600
MAX_JA4 = 4096  # 数える JA4 の種類の上限
MAX_HOSTS_PER_JA4 = 64


def _pack(first: int, last: int, count: int, saved: int) -> int:
    return (first << 96) | (last << 64) | (count << 32) | saved


class TlsStore:
    def __init__(self, max_entries: int, max_per_host: int) -> None:
        self.max_entries, self.max_per_host = max_entries, max_per_host
        self._hosts: OrderedDict[str, OrderedDict[tuple[str, str, str], int]] = OrderedDict()  # 更新の古いホストが先頭
        self._n = 0
        self._dirty: dict[tuple[str, str, str, str], None] = {}
        self._ja4: dict[str, set[str]] = {}
        self._ja4_full = False  # JA4 の種類の上限に達して、数えない JA4 がある
        self.evicted = 0

    def __len__(self) -> int:
        return self._n

    # ------------------------------------------------------------ 入力
    def note(self, host: str, ja4: str, sni: str, dst: str, ts_ns: int) -> bool:
        """記録する。この (ホスト, JA4) を初めて見たなら True(SNI・宛先が違うだけなら False)。"""
        ts = min(max(ts_ns // _NS, 0), _M32)
        new_pair = self._note_ja4(ja4, host)
        d = self._hosts.get(host)
        if d is None:
            d = self._hosts[host] = OrderedDict()
        else:
            self._hosts.move_to_end(host)
        key = (ja4, sni, dst)
        v = d.get(key)
        if v is not None:
            first, last, count, saved = v >> 96, (v >> 64) & _M32, (v >> 32) & _M32, v & _M32
            last = max(last, ts)
            count = min(count + 1, _M32)
            d[key] = _pack(first, last, count, saved)
            d.move_to_end(key)
            if last - saved >= _REFRESH_S:
                self._mark((host, *key))
            return new_pair
        d[key] = _pack(ts, ts, 1, 0)
        self._n += 1
        self._mark((host, *key))
        if len(d) > self.max_per_host:
            self._pop_oldest(host, d)
        while self._n > self.max_entries:
            self._evict_global()
        return new_pair

    def _note_ja4(self, ja4: str, host: str) -> bool:
        """JA4 → ホストの集合に入れる。このホストでは初めての JA4 なら True。"""
        s = self._ja4.get(ja4)
        if s is None:
            if len(self._ja4) >= MAX_JA4:
                self._ja4_full = True
                return False
            self._ja4[ja4] = {host}
            return True
        if host in s:
            return False
        if len(s) < MAX_HOSTS_PER_JA4:
            s.add(host)
        return True

    def _mark(self, key: tuple[str, str, str, str]) -> None:
        if len(self._dirty) >= self.max_entries:
            self._dirty.pop(next(iter(self._dirty)))
        self._dirty[key] = None

    def _pop_oldest(self, host: str, d: OrderedDict[tuple[str, str, str], int]) -> None:
        key, _ = d.popitem(last=False)
        self._n -= 1
        self.evicted += 1
        self._dirty.pop((host, *key), None)
        if not d:
            self._hosts.pop(host, None)

    def _evict_global(self) -> None:
        host = next(iter(self._hosts))
        self._pop_oldest(host, self._hosts[host])

    # ------------------------------------------------------------ 参照
    def hosts_using(self, ja4: str) -> int | None:
        """この JA4 をこれまでに使った内部ホストの数(上限 MAX_HOSTS_PER_JA4)。**一度も見ていなければ 0**。ただし JA4 の種類の上限に達していて、
        数えていないかもしれないときは None(= 珍しいかどうかは言えない)。検知器は、いまの接続を記録する前に呼ぶ(いまのホストは含まない)。"""
        s = self._ja4.get(ja4)
        if s is not None:
            return len(s)
        return None if self._ja4_full else 0

    def ja4_count(self) -> int:
        return len(self._ja4)

    def host_ja4s(self, host: str) -> set[str]:
        d = self._hosts.get(host)
        return {k[0] for k in d} if d else set()

    def rows(self, host: str | None = None) -> list[TlsRow]:
        """記録の全部(または 1 ホスト)。画面用ではなく、試験・診断用(画面は DB を読む)。"""
        out: list[TlsRow] = []
        for h, d in self._hosts.items():
            if host is not None and h != host:
                continue
            for (ja4, sni, dst), v in d.items():
                out.append(TlsRow(h, ja4, sni, dst, (v >> 96) * _NS, ((v >> 64) & _M32) * _NS, (v >> 32) & _M32))
        return out

    def pending(self) -> int:
        return len(self._dirty)

    # ------------------------------------------------------------ 保存
    def load(self, rows: Iterable[TlsRow]) -> int:
        """DB から読む(last_ns の新しい順に渡すこと)。保存済みとして扱う。上限は note と同じ。"""
        loaded = 0
        for r in reversed(list(rows)):
            self._note_ja4(r.ja4, r.host)
            d = self._hosts.get(r.host)
            if d is None:
                d = self._hosts[r.host] = OrderedDict()
            else:
                self._hosts.move_to_end(r.host)
            key = (r.ja4, r.sni, r.dst)
            if key in d:
                continue
            first, last = min(max(r.first_ns // _NS, 0), _M32), min(max(r.last_ns // _NS, 0), _M32)
            d[key] = _pack(first, last, min(max(r.count, 1), _M32), last)
            self._n += 1
            loaded += 1
            if len(d) > self.max_per_host:
                self._pop_oldest(r.host, d)
            while self._n > self.max_entries:
                self._evict_global()
        return loaded

    def take_dirty(self, limit: int = 5000) -> list[TlsRow]:
        out: list[TlsRow] = []
        while self._dirty and len(out) < limit:
            key = next(iter(self._dirty))
            del self._dirty[key]
            host, ja4, sni, dst = key
            d = self._hosts.get(host)
            v = None if d is None else d.get((ja4, sni, dst))
            if v is None or d is None:
                continue
            first, last, count = v >> 96, (v >> 64) & _M32, (v >> 32) & _M32
            d[(ja4, sni, dst)] = _pack(first, last, count, last)  # 既存のキーへの代入は、順序を変えない
            out.append(TlsRow(host, ja4, sni, dst, first * _NS, last * _NS, count))
        return out
