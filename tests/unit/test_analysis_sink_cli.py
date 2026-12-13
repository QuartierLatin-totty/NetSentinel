"""AnalysisSink(統計・消費者の隔離・Pipeline との結合)と、pcaptool の show / detail / dns。"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from analysis_builders import ethernet, ipv4, tcp4_frame, tcp6_frame, udp, udp4_frame, S4, D4
from dns_builders import a_rdata, header, name, question, record, simple_query

from netsentinel.analysis import AnalysisSink, summarize
from netsentinel.cli import pcaptool
from netsentinel.core.models import Direction, FrameBatch, LinkType, RawFrame
from netsentinel.pcap import PcapFileSource, PcapWriter
from netsentinel.pipeline import Pipeline


def raw(data: bytes, *, wire_len: int | None = None, ts: int = 1_700_000_000_000_000_000) -> RawFrame:
    return RawFrame(ts_ns=ts, data=data, wire_len=len(data) if wire_len is None else wire_len, cap_len=len(data),
                    ifindex=1, link_type=LinkType.ETHERNET, direction=Direction.IN, iface="eth0")


def batch(seq: int, frames: list[RawFrame]) -> FrameBatch:
    return FrameBatch(batch_seq=seq, kernel_drops=0, agent_drops=0, frames=tuple(frames))


class Collect:
    def __init__(self) -> None:
        self.summaries: list = []
        self.frames: list = []
        self.closed = 0

    def on_packets(self, frames, summaries) -> None:
        assert len(frames) == len(summaries)
        self.frames.extend(frames)
        self.summaries.extend(summaries)

    def close(self) -> None:
        self.closed += 1


class Boom(Collect):
    def __init__(self, fail_calls: set[int] | None = None) -> None:
        super().__init__()
        self.calls = 0
        self.fail_calls = fail_calls

    def on_packets(self, frames, summaries) -> None:
        self.calls += 1
        if self.fail_calls is None or self.calls in self.fail_calls:
            raise RuntimeError("boom")
        super().on_packets(frames, summaries)


MIXED = [
    raw(tcp4_frame(b"hello")),
    raw(tcp4_frame(b"x" * 100)[:50], wire_len=154),  # TCP ヘッダの途中で切れている
    raw(b"\x02" * 6 + b"\x04" * 6 + b"\x88\x88" + b"zz"),  # 未知の L3
    raw(ethernet(ipv4(17, udp(1, 2, b"abcd", src_ip=S4, dst_ip=D4), ), 0x0800)),
    raw(tcp6_frame(b"abc")),
]


# ============ AnalysisSink ============


def test_consumers_receive_frames_with_matching_summaries() -> None:
    c = Collect()
    sink = AnalysisSink([c])
    sink.handle(batch(1, MIXED))
    assert [summarize(f) for f in MIXED] == c.summaries and c.frames == MIXED


def test_stats_count_each_category() -> None:
    sink = AnalysisSink([])
    sink.handle(batch(1, MIXED[:3]))
    sink.handle(batch(2, MIXED[3:]))
    sink.handle(batch(3, []))  # 空のバッチは数えない
    st = sink.stats()
    assert (st.batches, st.packets) == (2, 5)
    assert st.bytes == sum(f.wire_len for f in MIXED)
    assert st.truncated == 1 and st.unknown_l3 == 1 and st.malformed == 0 and st.internal_errors == 0 and st.fragments == 0
    assert st.consumer_errors == {} and st.disabled_consumers == ()


def test_fragments_and_malformed_are_counted() -> None:
    frag = raw(ethernet(ipv4(17, udp(1, 2, b"abcd", src_ip=S4, dst_ip=D4), mf=True), 0x0800))
    bad = raw(ethernet(b"\x45\x00\x00\xff" + b"\x00" * 16, 0x0800))  # tot_len が実際より大きい
    sink = AnalysisSink([])
    sink.handle(batch(1, [frag, bad]))
    st = sink.stats()
    assert st.fragments == 1 and st.malformed == 1


def test_a_failing_consumer_does_not_stop_the_others_and_is_disabled_after_consecutive_failures(caplog) -> None:
    good, bad = Collect(), Boom()
    sink = AnalysisSink([bad, good], max_consumer_errors=3)
    with caplog.at_level(logging.ERROR):
        for i in range(6):
            sink.handle(batch(i, MIXED[:2]))
    assert len(good.summaries) == 12  # 失敗する消費者がいても、全バッチが届く
    assert bad.calls == 3  # 連続 3 回で外されて、以降は呼ばれない
    st = sink.stats()
    assert st.consumer_errors == {"Boom": 3} and st.disabled_consumers == ("Boom",)
    assert any("外しました" in r.message for r in caplog.records)


def test_a_success_resets_the_consecutive_failure_count() -> None:
    flaky = Boom(fail_calls={1, 2, 4, 5})  # 失敗・失敗・成功・失敗・失敗 → 連続は最大 2
    sink = AnalysisSink([flaky], max_consumer_errors=3)
    for i in range(5):
        sink.handle(batch(i, MIXED[:1]))
    st = sink.stats()
    assert st.disabled_consumers == () and st.consumer_errors == {"Boom": 4} and flaky.calls == 5


def test_same_class_consumers_get_distinct_names() -> None:
    sink = AnalysisSink([Boom(), Boom()], max_consumer_errors=1)
    sink.handle(batch(1, MIXED[:1]))
    assert sink.stats().consumer_errors == {"Boom": 1, "Boom#2": 1}


def test_close_closes_every_consumer_once_even_if_one_fails() -> None:
    class BadClose(Collect):
        def close(self) -> None:
            super().close()
            raise OSError("nope")

    a, b = BadClose(), Collect()
    sink = AnalysisSink([a, b])
    sink.close()
    sink.close()
    assert (a.closed, b.closed) == (1, 1) and sink.stats().consumer_errors == {"BadClose": 1}


def test_invalid_max_consumer_errors() -> None:
    with pytest.raises(ValueError):
        AnalysisSink([], max_consumer_errors=0)


def test_a_broken_frame_is_counted_not_raised(monkeypatch) -> None:
    # summarize が内部で壊れても、フラグで数えて続行する(summarize 自体は例外を出さない設計だが、ここでは結果の集計を確認する)
    from netsentinel.core.models.packet import F_INTERNAL_ERROR, F_MALFORMED
    import netsentinel.analysis.sink as sink_mod
    real = sink_mod.summarize

    def flaky(frame):
        s = real(frame)
        return s._replace(flags=s.flags | F_MALFORMED | F_INTERNAL_ERROR) if frame is MIXED[0] else s

    monkeypatch.setattr(sink_mod, "summarize", flaky)
    sink = AnalysisSink([])
    sink.handle(batch(1, MIXED))
    assert sink.stats().internal_errors == 1 and sink.stats().malformed == 1


def write_pcap(path: Path, frames: list[RawFrame]) -> Path:
    with PcapWriter(path) as w:
        for f in frames:
            w.write(f)
    return path


def test_pcap_to_pipeline_to_analysis_equals_per_frame_summaries(tmp_path: Path) -> None:
    frames = [raw(tcp4_frame(bytes([i % 256]) * (i % 50), seq=i), ts=1_700_000_000_000_000_000 + i * 1000)
              for i in range(700)] + MIXED
    path = write_pcap(tmp_path / "t.pcap", frames)
    c = Collect()
    sink = AnalysisSink([c])
    pipe = Pipeline(PcapFileSource(path, batch_max_frames=64), [sink], overflow="block")
    stats = pipe.run()
    assert stats.frames_out == len(frames) and c.closed == 1
    assert [s.ts_ns for s in c.summaries] == [f.ts_ns for f in frames]  # 順序も保たれる
    assert c.summaries == [summarize(f) for f in c.frames]
    assert sink.stats().packets == len(frames)


# ============ CLI: show / detail / dns ============


def dns_frame(payload: bytes, *, sport: int = 53000, dport: int = 53) -> bytes:
    return udp4_frame(payload, sport=sport, dport=dport)


@pytest.fixture
def sample(tmp_path: Path) -> Path:
    frames = [
        raw(tcp4_frame(b"", flags=0x02, seq=100), ts=1_700_000_000_000_000_000),
        raw(tcp4_frame(b"GET / HTTP/1.1\r\n", flags=0x18, seq=101, ack=1), ts=1_700_000_000_100_000_000),
        raw(dns_frame(simple_query("www.example.com", 1, ident=0x42)), ts=1_700_000_001_000_000_000),
        raw(dns_frame(header(0x42, qr=1, ra=1, qd=1, an=1) + question(name("www.example.com"))
                      + record(name("www.example.com"), 1, a_rdata("192.0.2.7"), ttl=30), sport=53, dport=53000),
            ts=1_700_000_001_050_000_000),
        raw(tcp6_frame(b"v6", flags=0x18), ts=1_700_000_002_000_000_000),
        raw(dns_frame(b"\x01\x02\x03"), ts=1_700_000_003_000_000_000),  # DNS ポートだが壊れている
    ]
    return write_pcap(tmp_path / "s.pcap", frames)


def test_show_prints_one_numbered_line_per_packet(sample: Path, capsys) -> None:
    assert pcaptool.main(["show", str(sample)]) == 0
    lines = capsys.readouterr().out.strip().split("\n")
    assert len(lines) == 6
    assert "TCP [S] seq 100" in lines[0] and "10.0.0.1:50000 > 10.0.0.2:443" in lines[0]
    assert "[P.]" in lines[1] and "len 16" in lines[1]
    assert "UDP" in lines[2] and ":53" in lines[2]
    assert "[2001:db8::1]:50000" in lines[4]


def test_show_with_filter_keeps_file_numbers(sample: Path, capsys) -> None:
    assert pcaptool.main(["show", str(sample), "-f", "udp port 53"]) == 0
    out = capsys.readouterr().out.strip().split("\n")
    assert len(out) == 3
    assert out[0].lstrip().startswith("3") and out[-1].lstrip().startswith("6")  # 番号はファイル内の通し番号


def test_show_count_limit_and_bad_filter(sample: Path, capsys) -> None:
    assert pcaptool.main(["show", str(sample), "-n", "2"]) == 0
    assert len(capsys.readouterr().out.strip().split("\n")) == 2
    assert pcaptool.main(["show", str(sample), "-f", "port and and"]) != 0
    assert capsys.readouterr().err  # エラーは stderr に


def test_detail_shows_layers_and_hexdump(sample: Path, capsys) -> None:
    assert pcaptool.main(["detail", str(sample), "2"]) == 0
    out = capsys.readouterr().out
    assert "Ethernet" in out and "IPv4" in out and "TCP" in out and "ペイロード" in out
    assert "47 45 54 20 2f 20" in out and "GET / HTTP" in out  # 16 進ダンプと ASCII 欄(16 バイトごとに折り返す)
    assert "0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00" in out  # 先頭は宛先 MAC から


@pytest.mark.parametrize("number", ["0", "7", "-1"])
def test_detail_rejects_numbers_out_of_range(sample: Path, capsys, number: str) -> None:
    assert pcaptool.main(["detail", str(sample), number]) != 0
    assert capsys.readouterr().err


def test_dns_command_lists_queries_and_responses(sample: Path, capsys) -> None:
    assert pcaptool.main(["dns", str(sample)]) == 0
    out = capsys.readouterr().out
    assert "id=0x0042" in out and "192.0.2.7" in out and "問い合わせ" in out and "応答" in out
    assert out.count("www.example.com") == 3  # 問い合わせ 1 + 応答の Q と AN


def test_dns_reports_summary_on_stderr(sample: Path, capsys) -> None:
    assert pcaptool.main(["dns", str(sample)]) == 0
    err = capsys.readouterr().err
    assert "DNS メッセージ 2 件" in err and "読めなかったもの 1 件" in err  # 壊れた 1 件は止まらずに数えて知らせる


def test_broken_pipe_is_quiet(sample: Path, monkeypatch, capsys) -> None:
    def boom(*a, **k):
        raise BrokenPipeError()
    monkeypatch.setattr(pcaptool, "cmd_show", boom)
    assert pcaptool.main(["show", str(sample)]) == 0
    assert capsys.readouterr().err == ""  # トレースバックも、エラー表示も出さない


def test_dns_count_limit(sample: Path, capsys) -> None:
    assert pcaptool.main(["dns", str(sample), "-n", "1"]) == 0
    assert capsys.readouterr().out.count("www.example.com") == 1


def test_missing_file_is_an_error_not_a_traceback(tmp_path: Path, capsys) -> None:
    for cmd in (["show", str(tmp_path / "no.pcap")], ["detail", str(tmp_path / "no.pcap"), "1"], ["dns", str(tmp_path / "no.pcap")]):
        assert pcaptool.main(cmd) != 0
    assert "no.pcap" in capsys.readouterr().err
