"""DetectionEngine: 重複の抑制・許可リスト・隔離(検知器の失敗)・上限・配信。検知器はダミーを使い、エンジンの責務だけを調べる。"""

from __future__ import annotations

import threading

from detect_builders import NS

from netsentinel.core.models import Alert, Severity
from netsentinel.detect import DetectConfig, DetectionEngine
from netsentinel.detect.base import Detector
from netsentinel.detect.engine import MAX_CONSECUTIVE_ERRORS


class Fake(Detector):
    name = "fake"
    cooldown_s = 10.0
    wants_packets = wants_flows = True

    def __init__(self, emit, ctx, *, fail=False) -> None:
        super().__init__(emit, ctx)
        self.fail, self.calls, self.ticks, self.closed = fail, 0, [], 0

    def on_packets(self, frames, summaries) -> None:
        self.calls += 1
        if self.fail:
            raise RuntimeError("boom")

    def on_flow(self, record) -> None:
        self.on_packets((), ())

    def tick(self, now_ns: int) -> None:
        self.ticks.append(now_ns)

    def close(self) -> None:
        self.closed += 1

    def tracked(self) -> int:
        return 7


def make(cfg=None, *, sinks=(), fail=False, key_by_dst=True):
    eng = DetectionEngine(cfg or DetectConfig(), on_alert=list(sinks), detectors=[])
    det = Fake(eng._emit, eng.ctx, fail=fail)  # noqa: SLF001
    det.key_by_dst = key_by_dst
    eng._dets.append(det)  # noqa: SLF001
    eng._cooldown[det.name] = det.cooldown_s  # noqa: SLF001
    eng._key_dst[det.name] = det.key_by_dst  # noqa: SLF001
    eng._pkt, eng._flow = [det], [det]  # noqa: SLF001
    return eng, det


def alert(t: float, *, src="203.0.113.1", dst="10.0.0.5", kind="k", sev=Severity.MEDIUM, **d) -> Alert:
    return Alert(round(t * NS), "fake", kind, sev, src, dst, "m", d)


def test_same_alert_inside_the_cooldown_is_emitted_once_and_counted() -> None:
    got: list[Alert] = []
    eng, det = make(sinks=[got.append])
    for t in (0, 1, 2, 9.9):
        det._emit(alert(t))  # noqa: SLF001
    assert [a.ts_ns for a in got] == [0]
    s = eng.stats()
    assert s.alerts == 1 and s.suppressed_cooldown == 3 and s.by_detector == {"fake": 1}
    det._emit(alert(10.0))  # noqa: SLF001 - ちょうど cooldown の長さ: 出す
    assert len(got) == 2 and got[1].details["suppressed"] == 3  # 抑えた数が、次のアラートに載る
    det._emit(alert(30))  # noqa: SLF001
    assert "suppressed" not in got[2].details  # 抑えていなければ載せない


def test_cooldown_boundary_is_exact() -> None:
    got: list[Alert] = []
    eng, det = make(sinks=[got.append])
    det._emit(alert(0))  # noqa: SLF001
    det._emit(Alert(10 * NS - 1, "fake", "k", Severity.MEDIUM, "203.0.113.1", "10.0.0.5", "m"))  # noqa: SLF001
    assert len(got) == 1
    det._emit(Alert(10 * NS, "fake", "k", Severity.MEDIUM, "203.0.113.1", "10.0.0.5", "m"))  # noqa: SLF001
    assert len(got) == 2


def test_different_key_parts_are_independent() -> None:
    got: list[Alert] = []
    eng, det = make(sinks=[got.append])
    det._emit(alert(0))  # noqa: SLF001
    det._emit(alert(0, kind="other"))  # noqa: SLF001
    det._emit(alert(0, src="203.0.113.2"))  # noqa: SLF001
    det._emit(alert(0, dst="10.0.0.6"))  # noqa: SLF001
    assert len(got) == 4 and eng.stats().suppressed_cooldown == 0


def test_a_higher_severity_is_emitted_even_inside_the_cooldown_but_a_lower_one_is_not() -> None:
    got: list[Alert] = []
    eng, det = make(sinks=[got.append])
    det._emit(alert(0, sev=Severity.LOW))  # noqa: SLF001
    det._emit(alert(1, sev=Severity.MEDIUM))  # noqa: SLF001 - 重大になった
    det._emit(alert(2, sev=Severity.MEDIUM))  # noqa: SLF001
    det._emit(alert(3, sev=Severity.LOW))  # noqa: SLF001
    det._emit(alert(4, sev=Severity.HIGH))  # noqa: SLF001
    assert [a.severity for a in got] == [Severity.LOW, Severity.MEDIUM, Severity.HIGH]
    det._emit(alert(5, sev=Severity.MEDIUM))  # noqa: SLF001 - HIGH を出したあとの MEDIUM は抑える
    assert len(got) == 3


def test_key_by_dst_false_groups_all_destinations_of_one_source() -> None:
    got: list[Alert] = []
    eng, det = make(sinks=[got.append], key_by_dst=False)
    for i in range(5):
        det._emit(alert(i, dst=f"10.0.0.{i + 1}"))  # noqa: SLF001
    assert len(got) == 1 and eng.stats().suppressed_cooldown == 4
    det._emit(alert(1, src="203.0.113.9"))  # noqa: SLF001 - 送信元が違えば別
    assert len(got) == 2


def test_allowlist_suppresses_when_either_side_matches_and_counts_it() -> None:
    got: list[Alert] = []
    eng, det = make(DetectConfig(allowlist=("203.0.113.0/24", "10.0.0.99")), sinks=[got.append])
    det._emit(alert(0, src="203.0.113.50"))  # noqa: SLF001
    det._emit(alert(1, src="198.51.100.1", dst="10.0.0.99"))  # noqa: SLF001
    det._emit(alert(2, src="198.51.100.1", dst="10.0.0.5"))  # noqa: SLF001
    assert len(got) == 1 and got[0].src == "198.51.100.1"
    s = eng.stats()
    assert s.suppressed_allowlist == 2 and s.alerts == 1 and s.suppressed_cooldown == 0
    det._emit(alert(3, src="", dst=""))  # noqa: SLF001 - アドレスの無いアラートは許可リストに当たらない
    assert len(got) == 2


def test_allowlist_with_ipv6_and_malformed_alert_addresses() -> None:
    got: list[Alert] = []
    eng, det = make(DetectConfig(allowlist=("2001:db8::/32",)), sinks=[got.append])
    det._emit(alert(0, src="2001:db8::5"))  # noqa: SLF001
    det._emit(alert(1, src="not an ip", dst="x"))  # noqa: SLF001 - 読めない文字列でも例外にならない
    assert len(got) == 1


def test_recent_is_newest_first_bounded_and_limited() -> None:
    eng, det = make(DetectConfig(recent_max=3))
    for i in range(5):
        det._emit(alert(i * 100, src=f"203.0.113.{i + 1}"))  # noqa: SLF001
    r = eng.recent()
    assert [a.src for a in r] == ["203.0.113.5", "203.0.113.4", "203.0.113.3"]
    assert [a.src for a in eng.recent(2)] == ["203.0.113.5", "203.0.113.4"] and eng.stats().alerts == 5


def test_cooldown_memory_is_bounded_and_old_keys_are_forgotten_on_tick() -> None:
    eng, det = make(DetectConfig(max_cooldown_keys=50))
    for i in range(500):
        det._emit(alert(0, src=f"203.0.{i // 250}.{i % 250 + 1}"))  # noqa: SLF001
    assert len(eng._last) == 50  # noqa: SLF001
    eng.tick(1000 * NS)  # cooldown(10 秒)の 2 倍を十分に過ぎた
    assert len(eng._last) == 0  # noqa: SLF001


def test_a_failing_sink_does_not_stop_other_sinks_or_detection() -> None:
    got: list[Alert] = []

    def bad(_a: Alert) -> None:
        raise OSError("disk")

    eng, det = make(sinks=[bad, got.append])
    det._emit(alert(0))  # noqa: SLF001
    det._emit(alert(0, src="203.0.113.2"))  # noqa: SLF001
    assert len(got) == 2 and eng.stats().sink_errors == 2


def test_a_failing_detector_is_isolated_counted_and_finally_disabled() -> None:
    eng, det = make(fail=True)
    for _ in range(MAX_CONSECUTIVE_ERRORS - 1):
        eng.on_packets([], [])
    assert eng.stats().disabled == () and eng.stats().errors == MAX_CONSECUTIVE_ERRORS - 1
    eng.on_flow(None)  # type: ignore[arg-type]
    s = eng.stats()
    assert s.disabled == ("fake",) and s.errors == MAX_CONSECUTIVE_ERRORS and s.detectors == ()
    n = det.calls
    eng.on_packets([], [])
    eng.on_flow(None)  # type: ignore[arg-type]
    eng.tick(5)
    assert det.calls == n and det.ticks == []  # 外された検知器は呼ばれない


def test_a_success_resets_the_consecutive_error_count() -> None:
    eng, det = make()
    for _ in range(MAX_CONSECUTIVE_ERRORS - 1):
        det.fail = True
        eng.on_packets([], [])
    det.fail = False
    eng.on_packets([], [])
    det.fail = True
    for _ in range(MAX_CONSECUTIVE_ERRORS - 1):
        eng.on_packets([], [])
    assert eng.stats().disabled == ()  # 連続ではないので外れない


def test_tick_and_close_reach_detectors_and_close_is_idempotent() -> None:
    eng, det = make()
    eng.tick(123)
    eng.close()
    eng.close()
    assert det.ticks == [123] and det.closed == 1 and eng.stats().tracked == {"fake": 7}


def test_stats_to_dict_is_json_safe() -> None:
    import json

    eng, det = make()
    det._emit(alert(0))  # noqa: SLF001
    d = eng.stats().to_dict()
    json.dumps(d)
    assert d["alerts"] == 1 and d["detectors"] == ["fake"] and d["by_detector"] == {"fake": 1}


def test_concurrent_readers_see_consistent_recent_lists() -> None:
    eng, det = make(DetectConfig(recent_max=50))
    stop = threading.Event()
    problems: list[str] = []

    def reader() -> None:
        while not stop.is_set():
            r = eng.recent()
            if len(r) > 50 or any(not isinstance(a, Alert) for a in r):
                problems.append("bad")
            eng.stats()

    th = [threading.Thread(target=reader) for _ in range(3)]
    [t.start() for t in th]
    for i in range(3000):
        det._emit(alert(i * 100, src=f"203.0.{i // 250 % 250}.{i % 250 + 1}"))  # noqa: SLF001
    stop.set()
    [t.join(5) for t in th]
    assert not problems and eng.stats().alerts == 3000


def test_engine_with_the_default_config_builds_every_detector_except_an_empty_blocklist() -> None:
    eng = DetectionEngine(DetectConfig())
    assert eng.stats().detectors == ("port_scan", "syn_flood", "dns", "beacon", "fanout", "conn_fail", "volume", "odd_packets", "baseline", "ja4", "dns_domain", "dns_server")  # bad_ip は files が空、long_conn は既定で無効
    off = DetectConfig(port_scan=DetectConfig().port_scan.__class__(enabled=False))
    assert "port_scan" not in DetectionEngine(off).stats().detectors


def test_engine_is_both_a_packet_consumer_and_a_flow_exporter() -> None:
    from netsentinel.core.interfaces import FlowExporter, PacketConsumer

    eng = DetectionEngine(DetectConfig())
    assert isinstance(eng, PacketConsumer) and isinstance(eng, FlowExporter)
    eng.on_packets([], [])  # 空のバッチでも例外にならない
