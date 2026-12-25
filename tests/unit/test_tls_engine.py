"""TLS の抽出の接続(Step 19): DetectionEngine・健全性・Monitor(サービスと同じ配線)・pcaptool tls・設定・bench の場面。"""

from __future__ import annotations

import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from netsentinel.analysis import summarize
from netsentinel.cli import pcaptool
from netsentinel.core.models import TLS_OK, HealthLevel, TlsEvent
from netsentinel.detect import DetectConfig, DetectionEngine, Ja4Config, TlsConfig
from netsentinel.detect.base import Detector
from netsentinel.loadtest.bench import GeneratedSource
from netsentinel.loadtest.scenarios import SCENARIOS
from netsentinel.pipeline import Pipeline
from netsentinel.service.monitor import Monitor
from netsentinel.stats.config import HealthConfig
from netsentinel.stats.health import HealthMonitor, HealthSample
from tests.unit.test_tls_stream import NS, T0, pieces
from tests.unit.tls_builders import client_hello, tcp

DATA = Path(__file__).parent / "data"


class Probe(Detector):
    name = "tls_probe"
    wants_tls = True

    def __init__(self, ctx=None, boom: bool = False) -> None:
        super().__init__(lambda a: None, ctx)  # type: ignore[arg-type]
        self.seen: list[TlsEvent] = []
        self.boom = boom

    def on_tls(self, events) -> None:
        if self.boom:
            raise RuntimeError("boom")
        self.seen.extend(events)


def feed(engine: DetectionEngine, frames) -> None:
    engine.on_packets(frames, [summarize(f) for f in frames])


def test_default_engine_reads_tls_and_exposes_counters() -> None:
    e = DetectionEngine(DetectConfig())
    feed(e, [tcp(client_hello(sni="a.test"))])
    t = e.stats().tls
    assert t["ok"] == 1 and t["candidates"] == 1 and t["pending"] == 0
    assert e.stats().to_dict()["tls"]["ok"] == 1


def test_disabled_tls_has_no_counters_and_costs_nothing() -> None:
    e = DetectionEngine(DetectConfig(tls=TlsConfig(enabled=False), ja4=Ja4Config(enabled=False)))
    feed(e, [tcp(client_hello())])
    assert e.stats().tls == {}


def test_explicit_detectors_have_no_tls_unless_asked() -> None:
    p = Probe()
    e = DetectionEngine(DetectConfig(), detectors=[p])
    feed(e, [tcp(client_hello())])
    assert p.seen == [] and e.stats().tls == {}
    p2 = Probe()
    e2 = DetectionEngine(DetectConfig(), detectors=[p2], with_tls=True)
    feed(e2, [tcp(client_hello(sni="b.test"))])
    assert [ev.hello.sni for ev in p2.seen] == ["b.test"] and p2.seen[0].status == TLS_OK


def test_detector_receives_failures_with_reason_too() -> None:
    p = Probe()
    e = DetectionEngine(DetectConfig(), detectors=[p], with_tls=True)
    feed(e, [tcp(client_hello(padding=800), snap=300)])
    assert len(p.seen) == 1 and p.seen[0].status != TLS_OK and p.seen[0].hello is None


def test_failing_tls_detector_is_isolated_and_disabled_after_5_errors() -> None:
    bad, good = Probe(boom=True), Probe()
    good.name = "good_probe"
    e = DetectionEngine(DetectConfig(), detectors=[bad, good], with_tls=True)
    for i in range(8):
        feed(e, [tcp(client_hello(sni=f"h{i}.test"), sport=1000 + i)])
    st = e.stats()
    assert "tls_probe" in st.disabled and st.errors >= 5
    assert len(good.seen) == 8  # もう一方は止まらない


def test_engine_split_hello_over_two_batches() -> None:
    raw = client_hello(sni="split.test", padding=2500)
    a, b = pieces(raw, 1400)
    e = DetectionEngine(DetectConfig())
    feed(e, [tcp(a, seq=1, ts=T0)])
    assert e.stats().tls["pending"] == 1
    feed(e, [tcp(b, seq=1401, ts=T0 + NS // 50)])
    t = e.stats().tls
    assert (t["ok"], t["reassembled"], t["pending"]) == (1, 1, 0)


# ---------------------------------------------------------------- 健全性
def _eval(*samples: HealthSample):
    h = HealthMonitor(HealthConfig())
    report = None
    for i, s in enumerate(samples):
        report = h.evaluate(s, (i + 1) * 5 * NS)
    return report


def test_health_warns_on_tls_truncated_with_snaplen_advice() -> None:
    r = _eval(HealthSample(), HealthSample(tls_truncated=3))
    issue = next(i for i in r.issues if i.code == "tls_truncated")
    assert issue.level == HealthLevel.WARN and "3 件" in issue.message and "2048" in issue.message


def test_health_warns_on_tls_missed_and_is_quiet_when_flat() -> None:
    r = _eval(HealthSample(), HealthSample(tls_missed=2))
    assert any(i.code == "tls_missed" for i in r.issues)
    r2 = _eval(HealthSample(tls_missed=9, tls_truncated=9), HealthSample(tls_missed=9, tls_truncated=9))
    assert not [i for i in r2.issues if i.code.startswith("tls_")]  # 昔の累計では警告しない


def run_monitor(frames) -> Monitor:
    m = Monitor("synthetic", wall_clock=False, detect_config=DetectConfig())
    m.view()  # 健全性は「最近の増分」で判定する。最初の評価が基準になる
    p = Pipeline(GeneratedSource(iter(frames)), [m.make_sink()], overflow="block")
    m.pipeline = p
    p.run()
    m.finish()
    return m


def test_service_path_shows_counts_and_gaps_in_the_view() -> None:
    """Monitor(サービスと live が使う)に流すと、件数と欠けが、統計(API の元)と健全性に見える。"""
    raw = client_hello(sni="ok.test")
    cut = client_hello(sni="cut.test", padding=900)
    frames = [tcp(raw, sport=2000 + i, ts=T0 + i * 1000) for i in range(5)]
    frames += [tcp(cut, sport=3000 + i, ts=T0 + 10_000 + i, snap=300) for i in range(2)]
    m = run_monitor(frames)
    v = m.view(finished=True)
    assert m.detect is not None
    t = m.detect.stats().tls
    assert t["ok"] == 5 and t["truncated"] == 2
    assert any(i.code == "tls_truncated" for i in v.health.issues)


def test_service_path_reassembles_in_bench_tls_scenario() -> None:
    frames = list(SCENARIOS["tls"](3000))
    m = run_monitor(frames)
    t = m.detect.stats().tls  # type: ignore[union-attr]
    assert t["ok"] > 150 and t["reassembled"] > 30 and t["incomplete"] == 0 and t["undecodable"] == 0
    assert t["pending"] <= 1  # 最後のところで、途中のものが 1 件ありうる


def test_bench_tls_flood_is_bounded() -> None:
    m = run_monitor(list(SCENARIOS["tls_flood"](20_000)))
    t = m.detect.stats().tls  # type: ignore[union-attr]
    assert t["pending"] <= 512 and t["pending_bytes"] <= 4 * 1024 * 1024 and t["dropped_full"] > 10_000
    assert any(i.code == "tls_missed" for i in m.view(finished=True).health.issues)


# ---------------------------------------------------------------- pcaptool
def test_pcaptool_tls_lists_real_recording() -> None:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        assert pcaptool.main(["tls", str(DATA / "lo_openssl.pcap")]) == 0
    lines = out.getvalue().splitlines()
    assert len(lines) == 6
    assert "sni=example.com alpn=h2,http/1.1" in lines[0] and "TLS 1.3" in lines[0] and "127.0.0.1:24443" in lines[0]
    assert "TLS 1.2" in lines[1] and "sni=www.example.org" in lines[1]
    assert "sni=-" in lines[3] and "alpn=-" in lines[3]
    assert "6 件" in err.getvalue()


def test_pcaptool_tls_count_and_failures(tmp_path: Path) -> None:
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        assert pcaptool.main(["tls", str(DATA / "lo_openssl.pcap"), "-n", "2"]) == 0
    assert len(out.getvalue().splitlines()) == 2


def test_pcaptool_tls_reports_cut_and_pending(tmp_path: Path) -> None:
    from netsentinel.core.models import FrameBatch
    from netsentinel.pcap import PcapSink

    path = tmp_path / "x.pcap"
    sink = PcapSink(path)
    raw = client_hello(sni="a.test", padding=2500)
    frames = (tcp(client_hello(padding=900), snap=300, sport=1, ts=T0), tcp(raw[:1400], seq=1, sport=2, ts=T0 + 1))
    sink.handle(FrameBatch(1, 0, 0, frames))
    sink.close()
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        assert pcaptool.main(["tls", str(path)]) == 0
    assert "truncated" in out.getvalue() and "incomplete" in out.getvalue()
    assert "snaplen" in err.getvalue()
    out2 = io.StringIO()
    with redirect_stdout(out2), redirect_stderr(io.StringIO()):
        pcaptool.main(["tls", str(path), "--ok-only"])
    assert out2.getvalue() == ""


def test_tls_config_default_and_toml_keys_documented() -> None:
    assert DetectConfig().tls.enabled is True
    with pytest.raises(TypeError):
        TlsConfig(enabled=True, bogus=1)  # type: ignore[call-arg]
