"""先頭の上限つき再構成(analysis/tls_stream.py)と、イベント源(analysis/tls_events.py)。"""

from __future__ import annotations

import random

from netsentinel.analysis import TlsEventSource, summarize
from netsentinel.analysis.tls import MAX_HELLO_BYTES
from netsentinel.analysis.tls_stream import FirstFlightAssembler
from netsentinel.core.models import (
    TLS_DROPPED,
    TLS_INCOMPLETE,
    TLS_OK,
    TLS_TOO_LARGE,
    TLS_TRUNCATED,
    TLS_UNDECODABLE,
    Direction,
)
from netsentinel.loadtest.frames import SYN, ip4, tcp_frame
from tests.unit.tls_builders import client_hello, frame, tcp

NS = 1_000_000_000
T0 = 1_700_000_000 * NS


def run(source: TlsEventSource, frames):
    sums = [summarize(f) for f in frames]
    return source.events(frames, sums)


def pieces(raw: bytes, *sizes: int) -> list[bytes]:
    out, pos = [], 0
    for n in sizes:
        out.append(raw[pos:pos + n])
        pos += n
    out.append(raw[pos:])
    return [p for p in out if p]


# ---------------------------------------------------------------- 1 パケット
def test_single_packet_is_stateless() -> None:
    src = TlsEventSource()
    ev = run(src, [tcp(client_hello(sni="one.test"))])
    assert len(ev) == 1 and ev[0].status == TLS_OK and ev[0].hello.sni == "one.test" and ev[0].segments == 1
    assert (ev[0].src, ev[0].sport, ev[0].dport) == (ip4(0x0A000005), 40000, 443)
    assert src.counters.pending == 0 and src.counters.ok == 1 and src.counters.candidates == 1


def test_any_port_and_non_tls_ignored() -> None:
    src = TlsEventSource()
    ev = run(src, [tcp(client_hello(), dport=8443), tcp(b"GET / HTTP/1.1\r\n\r\n"), tcp(b""), tcp(b"\x16"),
                   tcp(b"\x16\x03\x03\x00\x30\x02" + b"\x00" * 40)])
    assert [e.hello.sni for e in ev] == ["example.com"] and src.counters.candidates == 1


def test_same_batch_is_parsed_once() -> None:
    src = TlsEventSource()
    frames = [tcp(client_hello())]
    sums = [summarize(f) for f in frames]
    a = src.events(frames, sums)
    b = src.events(frames, sums)
    assert a is b and src.counters.ok == 1


def test_loopback_in_duplicate_is_skipped() -> None:
    src = TlsEventSource(frozenset({1}))
    raw = client_hello()
    ev = run(src, [tcp(raw, ifindex=1, direction=Direction.OUT), tcp(raw, ifindex=1, direction=Direction.IN)])
    assert len(ev) == 1


def test_malformed_candidate_is_counted_not_raised() -> None:
    src = TlsEventSource()
    bad = bytearray(client_hello())
    bad[43] = 0xFF  # session_id の長さを壊す
    ev = run(src, [tcp(bytes(bad))])
    assert [e.status for e in ev] == [TLS_UNDECODABLE] and src.counters.undecodable == 1


def test_snaplen_cut_is_reported_as_truncated() -> None:
    src = TlsEventSource()
    ev = run(src, [tcp(client_hello(padding=800), snap=300)])
    assert [e.status for e in ev] == [TLS_TRUNCATED] and src.counters.truncated == 1 and src.counters.pending == 0


def test_hello_complete_inside_snaplen_is_ok_even_if_packet_longer() -> None:
    raw = client_hello()
    ev = run(TlsEventSource(), [tcp(raw + b"\x17\x03\x03\x01\x00" + b"z" * 1200, snap=400)])
    assert [e.status for e in ev] == [TLS_OK]


def test_huge_declared_length_is_too_large_without_state() -> None:
    src = TlsEventSource()
    raw = b"\x16\x03\x01\x3f\xff\x01\x00\xff\xff" + b"\x00" * 100
    ev = run(src, [tcp(raw)])
    assert [e.status for e in ev] == [TLS_TOO_LARGE] and src.counters.pending == 0 and src.counters.too_large == 1


# ---------------------------------------------------------------- 分割
def test_two_segments_in_order() -> None:
    raw = client_hello(sni="split.test", padding=2000)
    a, b = pieces(raw, 1400)
    src = TlsEventSource()
    ev1 = run(src, [tcp(a, seq=5000, ts=T0)])
    assert ev1 == () and src.counters.pending == 1 and src.counters.pending_bytes == 1400
    ev2 = run(src, [tcp(b, seq=5000 + 1400, ts=T0 + NS // 100)])
    assert len(ev2) == 1 and ev2[0].status == TLS_OK and ev2[0].segments == 2 and ev2[0].hello.sni == "split.test"
    assert ev2[0].ts_ns == T0  # 先頭のパケットの時刻
    c = src.counters
    assert (c.pending, c.pending_bytes, c.ok, c.reassembled) == (0, 0, 1, 1)


def test_split_in_the_same_batch_and_three_segments() -> None:
    raw = client_hello(sni="three.test", padding=3000)
    parts = pieces(raw, 1200, 1200)
    frames = [tcp(p, seq=100 + sum(len(q) for q in parts[:i]), ts=T0 + i) for i, p in enumerate(parts)]
    ev = run(TlsEventSource(), frames)
    assert [e.status for e in ev] == [TLS_OK] and ev[0].segments == 3


def test_out_of_order_segments() -> None:
    raw = client_hello(sni="ooo.test", padding=3500)
    p = pieces(raw, 1000, 1000, 1000)
    off = [0, 1000, 2000, 3000]
    frames = [tcp(p[0], seq=7000, ts=T0)] + [tcp(p[i], seq=7000 + off[i], ts=T0 + i) for i in (3, 1, 2)]
    ev = run(TlsEventSource(), frames)
    assert [e.status for e in ev] == [TLS_OK] and ev[0].hello.sni == "ooo.test" and ev[0].segments == 4


def test_duplicate_and_overlap_first_wins() -> None:
    raw = client_hello(sni="dup.test", padding=2500)
    a, b = pieces(raw, 1400)
    evil = b"\x00" * 100  # 先頭と重なる位置に、別の中身を送る
    src = TlsEventSource()
    ev = run(src, [tcp(a, seq=10, ts=T0), tcp(a, seq=10, ts=T0 + 1), tcp(evil + a[100:300], seq=10, ts=T0 + 2),
                   tcp(a[1000:] + b, seq=10 + 1000, ts=T0 + 3)])  # 重なって続く
    assert [e.status for e in ev] == [TLS_OK] and ev[0].hello.sni == "dup.test"
    assert src.counters.duplicates >= 2


def test_too_many_out_of_order_segments_gives_up() -> None:
    raw = client_hello(padding=6000)
    frames = [tcp(raw[:1000], seq=1, ts=T0)] + [tcp(raw[1000 + 100 * i:1100 + 100 * i], seq=1 + 1500 + 200 * i, ts=T0 + i) for i in range(6)]
    src = TlsEventSource()
    ev = run(src, frames)
    assert [e.status for e in ev] == [TLS_DROPPED] and src.counters.dropped_ooo == 1 and src.counters.pending == 0


def test_missing_continuation_expires_after_5_seconds() -> None:
    raw = client_hello(padding=2500)
    src = TlsEventSource()
    assert run(src, [tcp(raw[:1400], seq=1, ts=T0)]) == ()
    assert run(src, [tcp(b"x", seq=9, sport=1, ts=T0 + 4 * NS)]) == ()  # 4 秒: まだ待つ
    assert src.counters.pending == 1
    ev = run(src, [tcp(b"x", seq=9, sport=1, ts=T0 + 5 * NS + 1)])
    assert [e.status for e in ev] == [TLS_INCOMPLETE] and src.counters.incomplete == 1 and src.counters.pending == 0
    assert ev[0].ts_ns == T0


def test_finish_flushes_pending_as_incomplete() -> None:
    src = TlsEventSource()
    run(src, [tcp(client_hello(padding=2500)[:1400], seq=1)])
    ev = src.finish()
    assert [e.status for e in ev] == [TLS_INCOMPLETE] and src.counters.pending == 0


def test_cut_continuation_makes_truncated() -> None:
    raw = client_hello(padding=3000)
    a, b = pieces(raw, 1400)
    src = TlsEventSource()
    ev = run(src, [tcp(a, seq=1, ts=T0), tcp(b, seq=1401, ts=T0 + 1, snap=300)])
    assert [e.status for e in ev] == [TLS_TRUNCATED] and src.counters.pending == 0


def test_other_connections_do_not_mix() -> None:
    r1, r2 = client_hello(sni="a.test", padding=2500), client_hello(sni="b.test", padding=2500)
    a1, b1 = pieces(r1, 1400)
    a2, b2 = pieces(r2, 1400)
    frames = [tcp(a1, seq=1, sport=1111, ts=T0), tcp(a2, seq=1, sport=2222, ts=T0 + 1),
              tcp(b2, seq=1401, sport=2222, ts=T0 + 2), tcp(b1, seq=1401, sport=1111, ts=T0 + 3)]
    ev = run(TlsEventSource(), frames)
    assert [(e.sport, e.hello.sni) for e in ev] == [(2222, "b.test"), (1111, "a.test")]


def test_new_connection_with_same_tuple_replaces_old() -> None:
    raw = client_hello(padding=2500)
    src = TlsEventSource()
    run(src, [tcp(raw[:1400], seq=1, ts=T0), tcp(raw[:1400], seq=900_000, ts=T0 + 1)])
    assert src.counters.pending == 1 and src.counters.incomplete == 1


def test_sequence_number_wraparound() -> None:
    raw = client_hello(sni="wrap.test", padding=2500)
    a, b = pieces(raw, 1400)
    base = 0xFFFFFFFF - 700
    ev = run(TlsEventSource(), [tcp(a, seq=base, ts=T0), tcp(b, seq=(base + 1400) & 0xFFFFFFFF, ts=T0 + 1)])
    assert [e.status for e in ev] == [TLS_OK]


def test_segment_before_head_is_ignored() -> None:
    raw = client_hello(padding=2500)
    a, b = pieces(raw, 1400)
    src = TlsEventSource()
    ev = run(src, [tcp(a, seq=5000, ts=T0), tcp(b"y" * 500, seq=4000, ts=T0 + 1), tcp(b, seq=6400, ts=T0 + 2)])
    assert [e.status for e in ev] == [TLS_OK]


# ---------------------------------------------------------------- 上限(大量の偽の先頭)
def _fake_head(i: int):
    """先頭だけで「続きがある」と宣言する偽物(ハンドシェイク長 3000)。"""
    head = b"\x16\x03\x01\x0b\xbc\x01\x00\x0b\xb8\x03\x03" + b"\x00" * 1000
    return tcp(head, seq=1, sport=1024 + i % 60000, src=ip4(0x0A010000 + i // 60000), ts=T0 + i)


def test_flood_of_fake_heads_stays_within_limits() -> None:
    src = TlsEventSource()
    frames = [_fake_head(i) for i in range(5000)]
    ev = run(src, frames)
    c = src.counters
    assert c.pending == 512 and c.pending_bytes <= 4 * 1024 * 1024
    assert c.dropped_full == 5000 - 512 and sum(1 for e in ev if e.status == TLS_DROPPED) == 5000 - 512
    # 期限が過ぎれば、すべて空になる
    ev2 = run(src, [tcp(b"z", sport=5, ts=T0 + 10 * NS)])
    assert c.pending == 0 and c.pending_bytes == 0 and c.incomplete == 512 and len(ev2) == 512


def test_memory_bound_under_random_attack() -> None:
    """壊れた・偽の先頭・順序外を大量に混ぜても、覚える量は 512 接続・4 MiB を超えない。"""
    rnd = random.Random(7)
    asm = FirstFlightAssembler()
    peak = peak_n = 0
    for i in range(30_000):
        key = (i % 5000, 1, 2, 3)
        ts = T0 + i * 100_000
        if rnd.random() < 0.5:
            asm.start(key, ts, rnd.getrandbits(32), bytes(rnd.randrange(100, 2000)), rnd.randrange(2000, 9000))
        else:
            asm.add(key, ts, rnd.getrandbits(32), bytes(rnd.randrange(1, 3000)))
        asm.expire(ts)
        peak, peak_n = max(peak, asm.held_bytes), max(peak_n, len(asm))
    assert peak <= 4 * 1024 * 1024 and peak_n <= 512
    assert asm.counters.pending_bytes == asm.held_bytes


def test_per_connection_bytes_never_exceed_8kib() -> None:
    asm = FirstFlightAssembler()
    asm.start("k", T0, 0, b"\x16\x03\x01\x10\x00\x01" + bytes(1400), 9000 - 1)
    for i in range(1, 40):
        asm.add("k", T0 + i, i * 1400 if i % 2 else 30000 - i, bytes(1400))
    assert asm.held_bytes <= MAX_HELLO_BYTES


def test_syn_packets_and_acks_are_ignored_quickly() -> None:
    src = TlsEventSource()
    f = frame(tcp_frame(ip4(1), ip4(2), 1, 443, SYN))
    assert run(src, [f]) == () and src.counters.candidates == 0


def test_garbage_frames_never_raise() -> None:
    rnd = random.Random(5)
    src = TlsEventSource()
    frames = []
    for i in range(3000):
        base = client_hello(padding=rnd.randrange(0, 3000)) if rnd.random() < 0.6 else bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(0, 200)))
        data = bytearray(base)
        for _ in range(rnd.randrange(0, 4)):
            if data:
                data[rnd.randrange(len(data))] = rnd.getrandbits(8)
        if rnd.random() < 0.5:
            data = data[:rnd.randrange(0, len(data) + 1)]
        frames.append(tcp(bytes(data), seq=rnd.choice((1, 1000, 1400)), sport=1 + i % 50, ts=T0 + i * 1000,
                          snap=rnd.choice((None, 100, 200))))
    for i in range(0, len(frames), 100):
        run(src, frames[i:i + 100])
    assert src.counters.pending <= 512 and src.counters.pending_bytes <= 4 * 1024 * 1024
