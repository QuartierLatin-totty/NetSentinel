"""TlsEventSource: パケットの束から、TCP の ClientHello だけを選んで 1 回だけ読み解き、TlsEvent にする(DnsEventSource と同じ形)。

  * 1 パケットに収まる ClientHello(ほとんど)は、そのパケットだけで読む。状態を持たない。
  * 分割されているときだけ、FirstFlightAssembler(tls_stream.py)で、先頭を上限つきで並べ直す。
  * 選ぶ前に、TCP ペイロードの先頭 6 バイトを見るだけの安い判定をする(ClientHello 以外の TCP パケットは、ほぼ素通り)。
    ポートでは絞らない(TLS は 443 以外でも使われる。先頭のバイト列で判定する)。
  * ループバック IF の IN 側の複製は、同じパケットを 2 回読まないように飛ばす。
  * 読めなかったものも、理由つきのイベントにして数える(「見えていない」を、見えるようにする)。
壊れたパケットで例外を出さない。スレッド安全ではない(呼び出し側が排他する)。
"""

from __future__ import annotations

from collections.abc import Sequence

from netsentinel.analysis.ja4 import ja4
from netsentinel.analysis.tls import MAX_HELLO_BYTES, looks_like_client_hello, parse_client_hello
from netsentinel.analysis.tls_stream import FirstFlightAssembler, Outcome
from netsentinel.core.errors import TlsError, TlsIncomplete, TlsTooLarge
from netsentinel.core.models import PacketSummary, RawFrame
from netsentinel.core.models.packet import F_FRAGMENT, F_LATER_FRAGMENT, PROTO_TCP
from netsentinel.core.models.raw_frame import Direction
from netsentinel.core.models.tls_event import (
    TLS_OK,
    TLS_TOO_LARGE,
    TLS_TRUNCATED,
    TLS_UNDECODABLE,
    TlsCounters,
    TlsEvent,
)

_IN = Direction.IN


class TlsEventSource:
    def __init__(self, loopback_ifindexes: frozenset[int] = frozenset(), assembler: FirstFlightAssembler | None = None) -> None:
        self.loopback = frozenset(loopback_ifindexes)
        self.counters = assembler.counters if assembler is not None else TlsCounters()
        self._asm = assembler if assembler is not None else FirstFlightAssembler(self.counters)
        self._last: tuple[Sequence[RawFrame], Sequence[PacketSummary], tuple[TlsEvent, ...]] | None = None

    def events(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> tuple[TlsEvent, ...]:
        last = self._last
        if last is not None and last[0] is frames and last[1] is summaries:
            return last[2]
        out = self._extract(frames, summaries)
        self._last = (frames, summaries, out)
        return out

    def finish(self) -> tuple[TlsEvent, ...]:
        """終了時: 続きが来なかったものを「読み切れなかった」イベントにする(pcap を最後まで読んだときなど)。"""
        return tuple(_event(o) for o in self._asm.flush())

    def _extract(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> tuple[TlsEvent, ...]:
        out: list[TlsEvent] = []
        asm, loop, c = self._asm, self.loopback, self.counters
        for frame, s in zip(frames, summaries, strict=True):
            if s.proto != PROTO_TCP or not s.payload_off or s.payload_len < 1 or s.flags & F_LATER_FRAGMENT:
                continue
            data, off = frame.data, s.payload_off
            if asm:  # 続きを待っている接続があるときだけ、期限と続きを調べる
                for o in asm.expire(s.ts_ns):
                    out.append(_event(o))
                key = (s.src, s.dst, s.sport, s.dport)
                if key in asm and (asm.in_window(key, s.tcp_seq) or not looks_like_client_hello(data, off)):
                    if not (s.direction == _IN and s.ifindex in loop):
                        have = min(len(data) - off, s.payload_len, MAX_HELLO_BYTES)
                        cut = have < min(s.payload_len, MAX_HELLO_BYTES)
                        done = asm.add(key, s.ts_ns, s.tcp_seq, data[off:off + have], cut=cut)
                        if done is not None:
                            out.append(_event(done))
                    continue
            if data[off:off + 1] != b"\x16" or not looks_like_client_hello(data, off):
                continue
            if s.direction == _IN and s.ifindex in loop:
                continue
            c.candidates += 1
            if s.flags & F_FRAGMENT:  # IP 断片の先頭だけでは、読み切れない
                c.truncated += 1
                out.append(TlsEvent(s.ts_ns, s.src, s.dst, s.sport, s.dport, TLS_TRUNCATED))
                continue
            want = min(s.payload_len, MAX_HELLO_BYTES)
            have = min(len(data) - off, want)
            cut = have < want
            try:
                hello = parse_client_hello(data[off:off + have])
            except TlsIncomplete as exc:
                if cut:  # このパケットの中で、キャプチャが切れている
                    c.truncated += 1
                    out.append(TlsEvent(s.ts_ns, s.src, s.dst, s.sport, s.dport, TLS_TRUNCATED))
                else:  # 続きは次のセグメント
                    o = asm.start((s.src, s.dst, s.sport, s.dport), s.ts_ns, s.tcp_seq, data[off:off + have], exc.needed)
                    if o is not None:
                        out.append(_event(o))
            except TlsTooLarge:
                c.too_large += 1
                out.append(TlsEvent(s.ts_ns, s.src, s.dst, s.sport, s.dport, TLS_TOO_LARGE))
            except TlsError:
                c.undecodable += 1
                out.append(TlsEvent(s.ts_ns, s.src, s.dst, s.sport, s.dport, TLS_UNDECODABLE))
            else:
                c.ok += 1
                out.append(TlsEvent(s.ts_ns, s.src, s.dst, s.sport, s.dport, TLS_OK, hello, 1, ja4(hello)))
        if summaries and asm:
            for o in asm.expire(summaries[-1].ts_ns):
                out.append(_event(o))
        return tuple(out)


def _event(o: Outcome) -> TlsEvent:
    src, dst, sport, dport = o.key  # type: ignore[misc]
    return TlsEvent(o.ts_ns, src, dst, sport, dport, o.status, o.hello, o.segments, ja4(o.hello) if o.hello is not None else "")
