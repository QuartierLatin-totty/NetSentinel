"""DnsEventSource / DnsEvent: DNS を 1 パケット 1 回だけ読み、統計と検知が同じ結果を共有する(結果は、それぞれ単独で読んだときと同じ)。"""

from __future__ import annotations

import random

import dns_builders as dnsb
from analysis_builders import tcp4_frame, udp4_frame
from detect_builders import Sink
from test_stats_dns import query, raw, response

from netsentinel.analysis import DnsEventSource, summarize
from netsentinel.core.models import DNS_FRAGMENT, DNS_OK, DNS_UNDECODABLE, Direction
from netsentinel.detect import DetectConfig, DetectionEngine
from netsentinel.service.monitor import Monitor
from netsentinel.stats import DnsStats


def summaries(frames):
    return [summarize(f) for f in frames]


def test_event_fields_and_statuses() -> None:
    nx = response("Zzz.Invalid", 3, 2.0)
    broken = raw(udp4_frame(b"\x01\x02\x03", 40000, 53), 3.0)
    tcp = raw(tcp4_frame(b"x", sport=40000, dport=53), 4.0)
    not_dns_port = raw(udp4_frame(dnsb.simple_query("a.example.com"), 40000, 9999), 5.0)
    frames = [query("A.Example.com", 1.0), nx, broken, tcp, not_dns_port]
    evs = DnsEventSource().events(frames, summaries(frames))
    assert len(evs) == 3  # TCP と別ポートは、DNS として扱わない
    q, n, b = evs
    assert (q.status, q.is_response, q.qname, q.has_question, q.dport) == (DNS_OK, False, "A.Example.com", True, 53)  # 名前の大文字小文字は、そのまま
    assert (n.status, n.is_response, n.rcode, n.qname, n.sport) == (DNS_OK, True, 3, "Zzz.Invalid", 53)
    assert b.status == DNS_UNDECODABLE and b.qname == ""


def test_event_carries_the_query_type_of_the_first_question() -> None:
    frames = [raw(udp4_frame(dnsb.simple_query("a.example.com", qtype=16), 40000, 53), 1.0), query("b.example.com", 2.0),
              raw(udp4_frame(b"\x01\x02\x03", 40000, 53), 3.0)]
    txt, a, bad = DnsEventSource().events(frames, summaries(frames))
    assert (txt.qtype, a.qtype, bad.qtype) == (16, 1, 0)


def test_same_batch_is_parsed_once_and_new_batch_is_parsed_again() -> None:
    src = DnsEventSource()
    frames = [query(f"n{i}.example.com", 1 + i * 0.01) for i in range(5)]
    sm = summaries(frames)
    first = src.events(frames, sm)
    assert src.parsed == 5 and src.events(frames, sm) is first and src.parsed == 5  # 同じ束 → 解析しない
    frames2 = [query("x.example.com", 9.0)]
    src.events(frames2, summaries(frames2))
    assert src.parsed == 6


def test_loopback_in_copies_are_dropped_and_fragments_are_marked_not_parsed() -> None:
    lo = DnsEventSource(loopback_ifindexes=frozenset({1}))
    dup = [query("a.example.com", 1.0, d=Direction.IN, ifindex=1), query("a.example.com", 1.0, d=Direction.OUT, ifindex=1)]
    assert len(lo.events(dup, summaries(dup))) == 1
    from netsentinel.core.models.packet import F_FRAGMENT, F_LATER_FRAGMENT

    base = summarize(query("a.example.com"))
    first, later = base._replace(flags=F_FRAGMENT), base._replace(flags=F_LATER_FRAGMENT | F_FRAGMENT, payload_off=0)
    src = DnsEventSource()
    [ev] = src.events([query("a.example.com")] * 2, [first, later])  # 後続のフラグメントは、そもそも対象外
    assert ev.status == DNS_FRAGMENT and src.parsed == 0


def _mixed_traffic(n: int = 400):
    rng = random.Random(7)
    frames = []
    for i in range(n):
        t = 1.0 + i * 0.01
        kind = rng.random()
        if kind < 0.45:
            name = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rng.choice([8, 30, 60])))
            frames.append(query(f"{name}.example.com", t))
        elif kind < 0.8:
            frames.append(response("".join(rng.choice("abcdefghij") for _ in range(12)) + ".invalid", 3, t))
        elif kind < 0.9:
            frames.append(response("ok.example.com", rng.choice([0, 2]), t))
        else:
            frames.append(raw(udp4_frame(bytes(rng.randrange(256) for _ in range(rng.randrange(1, 40))), 40000, 53), t))
    return frames


def _run(shared: bool):
    frames = _mixed_traffic()
    alerts = Sink()
    cfg = DetectConfig()
    src = DnsEventSource() if shared else None
    ds = DnsStats(events=src)
    eng = DetectionEngine(cfg, on_alert=[alerts], dns_events=src)
    for i in range(0, len(frames), 50):  # 束ごとに、統計 → 検知の順で渡す(Monitor と同じ)
        chunk = frames[i:i + 50]
        sm = summaries(chunk)
        ds.on_packets(chunk, sm)
        eng.on_packets(chunk, sm)
    eng.close()
    return ds, eng, alerts, src


def test_shared_and_separate_sources_give_identical_stats_and_alerts() -> None:
    ds1, eng1, al1, src = _run(shared=True)
    ds2, eng2, al2, _ = _run(shared=False)
    assert ds1.snapshot() == ds2.snapshot()
    assert [a.to_dict() for a in al1.alerts] == [a.to_dict() for a in al2.alerts] and al1.alerts  # アラートが出る入力であること
    assert eng1.stats().to_dict() == eng2.stats().to_dict()
    assert src.parsed == len(_mixed_traffic())  # 共有していれば、パケットごとに 1 回(統計と検知で 2 回ではない)


def test_monitor_shares_one_parse_between_dns_stats_and_detection() -> None:
    m = Monitor("t", wall_clock=False, detect_config=DetectConfig())
    frames = _mixed_traffic(120)
    sm = summaries(frames)
    for c in m.consumers:
        c.on_packets(frames, sm)
    src = m.dns._events  # noqa: SLF001
    assert m.detect is not None and m.detect._dns_events is src  # noqa: SLF001
    assert src.parsed == 120
    m.finish()
