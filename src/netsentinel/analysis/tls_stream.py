"""先頭の上限つき再構成(Step 19): 分割された ClientHello だけを、TCP の先頭から並べ直す。

**汎用の TCP ストリーム再構成ではない**。目的は「最初のクライアントのフライト(ClientHello)を読む」ことだけで、
そのために覚えるのは、ClientHello の先頭が見えて、まだ続きが要るときの、先頭の数 KB だけ。

  * ClientHello が 1 パケットに収まるとき(ほとんど)は、ここに来ない(状態を持たない)。
  * 先頭が見えて、続きが要るとき(ポスト量子の鍵共有などで、約 1.5 KB を超えるとき)だけ、接続ごとに覚える。
  * 上限(ここを超えたら、覚えずに捨てて、数える。メモリは、攻撃者が何をしても、この上限を超えない):
      1 接続 8 KiB / 同時 512 接続 / 合計 4 MiB / 5 秒で期限切れ / 順序外のセグメントは接続あたり 4 個まで。
  * 重なったバイトは、先に届いたものを正とする(あとから別の内容で上書きさせない: 検知を迂回する細工への備え)。
  * 先頭より前のバイトは読まない(先頭が見えていない接続は、始められない)。
  * 時間は、パケットの時刻(ts_ns)だけを使う(壁時計を読まない。pcap の再生でも同じ結果になる)。
スレッド安全ではない(呼び出し側が排他する)。
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Hashable
from typing import NamedTuple

from netsentinel.analysis.tls import MAX_HELLO_BYTES, ClientHello, parse_client_hello
from netsentinel.core.errors import TlsError, TlsIncomplete, TlsTooLarge
from netsentinel.core.models.tls_event import (
    TLS_DROPPED,
    TLS_INCOMPLETE,
    TLS_OK,
    TLS_TOO_LARGE,
    TLS_TRUNCATED,
    TLS_UNDECODABLE,
    TlsCounters,
)

MAX_PENDING = 512  # 同時に覚える接続
MAX_PENDING_BYTES = 4 * 1024 * 1024  # 覚えるバイトの合計(512 × 8 KiB と同じ)
TIMEOUT_NS = 5_000_000_000  # 先頭が見えてから、読み切るまでの期限
MAX_OUT_OF_ORDER = 4  # 接続ごとに、先頭の続きより先に届いた(間が空いている)セグメントを、いくつ待つか
_HALF = 0x80000000


class Outcome(NamedTuple):
    key: Hashable
    ts_ns: int  # 先頭のセグメントの時刻
    status: int
    hello: ClientHello | None
    segments: int


class _Conn:
    __slots__ = ("base", "buf", "held", "need", "ooo", "segments", "ts_ns")

    def __init__(self, ts_ns: int, base: int, data: bytes, need: int) -> None:
        self.ts_ns = ts_ns
        self.base = base  # 先頭のバイトの TCP シーケンス番号
        self.buf = bytearray(data)  # 先頭から途切れなく並んだバイト
        self.held = len(data)  # buf + ooo のバイト数(接続ごとの上限の対象)
        self.need = need  # buf がこの長さになるまで、読み直さない
        self.ooo: dict[int, bytes] = {}  # 先頭からの位置 → 間が空いている続き
        self.segments = 1


class FirstFlightAssembler:
    def __init__(self, counters: TlsCounters | None = None, *, max_pending: int = MAX_PENDING, max_bytes: int = MAX_PENDING_BYTES,
                 max_hello: int = MAX_HELLO_BYTES, timeout_ns: int = TIMEOUT_NS, max_ooo: int = MAX_OUT_OF_ORDER) -> None:
        self.counters = counters if counters is not None else TlsCounters()
        self._max_pending, self._max_bytes, self._max_hello = max_pending, max_bytes, max_hello
        self._timeout_ns, self._max_ooo = timeout_ns, max_ooo
        self._conns: OrderedDict[Hashable, _Conn] = OrderedDict()  # 作った順(= 古い順)
        self._bytes = 0

    def __len__(self) -> int:
        return len(self._conns)

    def __contains__(self, key: Hashable) -> bool:
        return key in self._conns

    def in_window(self, key: Hashable, seq: int) -> bool:
        """このシーケンス番号は、覚えている接続の先頭から 8 KiB の範囲(= 続き、または先頭の再送)か。範囲外の先頭らしいものは、新しい接続。"""
        st = self._conns.get(key)
        return st is not None and ((seq - st.base) & 0xFFFFFFFF) < self._max_hello

    @property
    def held_bytes(self) -> int:
        return self._bytes

    # ------------------------------------------------------------ 入力
    def start(self, key: Hashable, ts_ns: int, seq: int, data: bytes, need: int) -> Outcome | None:
        """先頭のセグメント(ClientHello の先頭で、まだ続きが要る)。覚えられなければ、理由つきの Outcome を返す。
        need: 読み切るのに最低限必要な長さ(TlsIncomplete.needed)。すでに覚えている同じ接続が来たら、新しい接続とみなして置き換える。"""
        c = self.counters
        old = self._conns.get(key)
        if old is not None:
            if old.base == seq:  # 先頭の再送: 重なりとして扱う
                return self.add(key, ts_ns, seq, data)
            self._forget(key)
            c.incomplete += 1
            self._sync()
        if need > self._max_hello:
            c.too_large += 1
            return Outcome(key, ts_ns, TLS_TOO_LARGE, None, 1)
        data = data[:self._max_hello]
        if len(self._conns) >= self._max_pending or self._bytes + len(data) > self._max_bytes:
            c.dropped_full += 1
            return Outcome(key, ts_ns, TLS_DROPPED, None, 1)
        self._conns[key] = _Conn(ts_ns, seq, data, need)
        self._bytes += len(data)
        self._sync()
        return None

    def add(self, key: Hashable, ts_ns: int, seq: int, data: bytes, *, cut: bool = False) -> Outcome | None:
        """覚えている接続の続きのセグメント。読み切れたら(または、諦めたら)Outcome を返す。まだなら None。
        cut: このセグメントは、キャプチャで途中が切れている(穴ができるので、この接続は読めない)。"""
        st = self._conns.get(key)
        if st is None:
            return None
        c = self.counters
        off = (seq - st.base) & 0xFFFFFFFF
        if off >= _HALF or off >= self._max_hello:  # 先頭より前、または、読む範囲より先
            return None
        if cut:
            return self._finish(key, st, TLS_TRUNCATED)
        data = data[:self._max_hello - off]
        buf = st.buf
        blen = len(buf)
        end = off + len(data)
        if end <= blen:  # 全部、すでにあるバイト(再送)。先に届いた方を正とする
            c.duplicates += 1
            return None
        if off <= blen:
            self._append(st, data[blen - off:])
            st.segments += 1
            self._drain(st)
        else:  # 間が空いている(順序が入れ替わった)
            if off in st.ooo:
                c.duplicates += 1
                return None
            if len(st.ooo) >= self._max_ooo:
                c.dropped_ooo += 1
                return self._finish(key, st, TLS_DROPPED, counted=True)
            room = self._max_hello - st.held
            if room <= 0:
                c.dropped_ooo += 1
                return self._finish(key, st, TLS_DROPPED, counted=True)
            data = data[:room]
            st.ooo[off] = data
            st.held += len(data)
            self._bytes += len(data)
            st.segments += 1
            self._sync()
            return None
        if self._bytes > self._max_bytes:  # 設定で上限を小さくしたときの保険(通常は 512 × 8 KiB で超えない)
            c.dropped_full += 1
            return self._finish(key, st, TLS_DROPPED, counted=True)
        if len(st.buf) < st.need:
            self._sync()
            return None
        return self._try_parse(key, st)

    def expire(self, now_ns: int) -> list[Outcome]:
        """期限(先頭が見えてから 5 秒)を過ぎた接続を、読めなかったものとして返す。古い順に調べるので、期限切れが無ければ O(1)。"""
        out: list[Outcome] = []
        conns = self._conns
        while conns:
            key = next(iter(conns))
            st = conns[key]
            if now_ns - st.ts_ns < self._timeout_ns:
                break
            out.append(Outcome(key, st.ts_ns, TLS_INCOMPLETE, None, st.segments))
            self.counters.incomplete += 1
            self._forget(key)
        if out:
            self._sync()
        return out

    def flush(self) -> list[Outcome]:
        """終了時: まだ覚えているものを、すべて「読み切れなかった」として返す(pcap を読み終えたときなど)。"""
        out = [Outcome(k, st.ts_ns, TLS_INCOMPLETE, None, st.segments) for k, st in self._conns.items()]
        self.counters.incomplete += len(out)
        self._conns.clear()
        self._bytes = 0
        self._sync()
        return out

    # ------------------------------------------------------------ 内部
    def _append(self, st: _Conn, new: bytes) -> None:
        st.buf += new
        st.held += len(new)
        self._bytes += len(new)

    def _drain(self, st: _Conn) -> None:
        """間が空いていたセグメントのうち、つながったものを、先頭の並びに取り込む。"""
        ooo = st.ooo
        while ooo:
            o = min(ooo)
            blen = len(st.buf)
            if o > blen:
                return
            d = ooo.pop(o)
            st.held -= len(d)
            self._bytes -= len(d)
            if o + len(d) > blen:
                self._append(st, d[blen - o:])
            else:
                self.counters.duplicates += 1

    def _try_parse(self, key: Hashable, st: _Conn) -> Outcome | None:
        try:
            hello = parse_client_hello(bytes(st.buf))
        except TlsIncomplete as exc:
            if exc.needed > self._max_hello:
                return self._finish(key, st, TLS_TOO_LARGE)
            st.need = max(exc.needed, len(st.buf) + 1)
            self._sync()
            return None
        except TlsTooLarge:
            return self._finish(key, st, TLS_TOO_LARGE)
        except TlsError:
            return self._finish(key, st, TLS_UNDECODABLE)
        return self._finish(key, st, TLS_OK, hello)

    def _finish(self, key: Hashable, st: _Conn, status: int, hello: ClientHello | None = None, *, counted: bool = False) -> Outcome:
        self._forget(key)
        self._sync()
        c = self.counters
        if not counted:
            if status == TLS_OK:
                c.ok += 1
                if st.segments > 1:
                    c.reassembled += 1
            elif status == TLS_UNDECODABLE:
                c.undecodable += 1
            elif status == TLS_TRUNCATED:
                c.truncated += 1
            elif status == TLS_TOO_LARGE:
                c.too_large += 1
        return Outcome(key, st.ts_ns, status, hello, st.segments)

    def _forget(self, key: Hashable) -> None:
        st = self._conns.pop(key)
        self._bytes -= st.held

    def _sync(self) -> None:
        self.counters.pending = len(self._conns)
        self.counters.pending_bytes = self._bytes
