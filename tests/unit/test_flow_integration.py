"""実フレーム → AnalysisSink → FlowTable、pcap → Pipeline → Flow、pcaptool flows。"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from analysis_builders import D4, S4, ethernet, ip4, ipv4, tcp, udp
from flow_builders import ACK, FIN, SYN

from netsentinel.analysis import AnalysisSink, summarize
from netsentinel.cli import pcaptool
from netsentinel.core.models import Direction, EndReason, FrameBatch, LinkType, RawFrame, TcpState
from netsentinel.flow import FlowConfig, FlowTable, ListExporter
from netsentinel.pcap import PcapFileSource, PcapNgWriter, PcapWriter
from netsentinel.pipeline import Pipeline

BASE = 1_700_000_000 * 10**9


def tcp_frame(from_client: bool, flags: int, *, seq: int = 0, ack: int = 0, payload: bytes = b"", cport: int = 50000,
              sport: int = 443, src: str = "10.0.0.1", dst: str = "10.0.0.2") -> bytes:
    a, b = (src, dst) if from_client else (dst, src)
    pa, pb = (cport, sport) if from_client else (sport, cport)
    seg = tcp(pa, pb, seq=seq, ack=ack, flags=flags, payload=payload, src_ip=ip4(a), dst_ip=ip4(b))
    return ethernet(ipv4(6, seg, a, b), 0x0800)


def raw(data: bytes, t: float, *, direction: Direction = Direction.OUT, iface: str = "eth0", ifindex: int = 1) -> RawFrame:
    return RawFrame(ts_ns=BASE + round(t * 1e9), data=data, wire_len=len(data), cap_len=len(data), ifindex=ifindex,
                    link_type=LinkType.ETHERNET, direction=direction, iface=iface)


def session(cport: int = 50000, t0: float = 0.0, body: bytes = b"GET / HTTP/1.1\r\n\r\n") -> list[RawFrame]:
    f = lambda c, fl, **kw: tcp_frame(c, fl, cport=cport, **kw)  # noqa: E731
    return [
        raw(f(True, SYN, seq=100), t0), raw(f(False, SYN | ACK, seq=900, ack=101), t0 + 0.001),
        raw(f(True, ACK, seq=101, ack=901), t0 + 0.002), raw(f(True, ACK | 8, seq=101, ack=901, payload=body), t0 + 0.01),
        raw(f(False, ACK, seq=901, ack=101 + len(body)), t0 + 0.02), raw(f(False, ACK | 8, seq=901, payload=b"x" * 1000), t0 + 0.03),
        raw(f(True, FIN | ACK, seq=101 + len(body)), t0 + 0.04), raw(f(False, FIN | ACK, seq=1901), t0 + 0.05),
        raw(f(True, ACK, seq=102 + len(body)), t0 + 0.06)]


def test_real_frames_through_analysis_to_a_complete_flow_record() -> None:
    ex = ListExporter()
    table = FlowTable([ex])
    sink = AnalysisSink([table])
    frames = session()
    sink.handle(FrameBatch(1, 0, 0, tuple(frames)))
    sink.close()  # AnalysisSink が FlowTable を閉じる → 残りが SHUTDOWN で出る
    (r,) = ex.records
    assert (r.client_ip, r.client_port, r.server_ip, r.server_port) == ("10.0.0.1", 50000, "10.0.0.2", 443)
    assert r.tcp_state is TcpState.CLOSED and r.answered and not r.midstream and r.end_reason is EndReason.SHUTDOWN
    assert (r.c2s_packets, r.s2c_packets) == (5, 4) and (r.c2s_payload, r.s2c_payload) == (18, 1000)
    assert r.c2s_bytes == sum(len(f.data) for f in frames if summarize(f).src_ip == "10.0.0.1")
    assert (r.syn_count, r.fin_count, r.rst_count, r.anomalous_packets) == (1, 2, 0, 0)
    assert r.start_ns == BASE and r.end_ns == BASE + 60_000_000


def test_udp_exchange_and_arp_are_handled_by_the_real_parser() -> None:
    q = ethernet(ipv4(17, udp(5555, 53, b"q", src_ip=ip4(S4), dst_ip=ip4(D4)), S4, D4), 0x0800)
    a = ethernet(ipv4(17, udp(53, 5555, b"aa", src_ip=ip4(D4), dst_ip=ip4(S4)), D4, S4), 0x0800)
    arp = b"\xff" * 6 + b"\x02" * 6 + b"\x08\x06" + b"\x00" * 28
    ex = ListExporter()
    table = FlowTable([ex])
    AnalysisSink([table]).handle(FrameBatch(1, 0, 0, (raw(q, 0), raw(a, 0.1), raw(arp, 0.2))))
    table.close()
    (r,) = ex.records
    assert (r.proto, r.client_port, r.server_port, r.c2s_payload, r.s2c_payload) == (17, 5555, 53, 1, 2)
    assert table.stats().ignored_non_ip == 1


def test_pcap_to_pipeline_to_flows_matches_processing_summaries_directly(tmp_path: Path) -> None:
    frames: list[RawFrame] = []
    for i in range(30):
        frames += session(cport=40000 + i, t0=i * 0.5)
    frames.sort(key=lambda f: f.ts_ns)
    path = tmp_path / "s.pcap"
    with PcapWriter(path) as w:
        for f in frames:
            w.write(f)
    ex = ListExporter()
    Pipeline(PcapFileSource(path, batch_max_frames=17), [AnalysisSink([FlowTable([ex])])], overflow="block").run()
    direct = ListExporter()
    t = FlowTable([direct])
    for f in frames:
        t.process(summarize(f))
    t.close()
    assert len(ex.records) == 30
    key = lambda r: (r.flow_id, r.segment)  # noqa: E731
    # 期限切れの確認(sweep)はバッチの区切りで走るので、end_reason(CLOSED と SHUTDOWN)は違いうる。数えた中身は同じ
    strip = lambda rs: sorted((replace(r, end_reason=None) for r in rs), key=key)  # noqa: E731
    assert strip(ex.records) == strip(direct.records)
    assert {r.end_reason for r in ex.records} <= {EndReason.CLOSED, EndReason.SHUTDOWN}
    assert all(r.tcp_state is TcpState.CLOSED and r.packets == 9 for r in ex.records)


# ============ pcaptool flows ============


@pytest.fixture
def capture(tmp_path: Path) -> Path:
    frames = session(cport=50000, t0=0) + session(cport=50001, t0=1, body=b"x" * 5000)
    frames.append(raw(tcp_frame(True, SYN, seq=5, cport=50002, sport=22), 2.0))  # 応答なし
    frames.sort(key=lambda f: f.ts_ns)
    path = tmp_path / "c.pcap"
    with PcapWriter(path) as w:
        for f in frames:
            w.write(f)
    return path


def test_flows_command_lists_each_flow(capture: Path, capsys) -> None:
    assert pcaptool.main(["flows", str(capture)]) == 0
    cap = capsys.readouterr()
    lines = cap.out.strip().split("\n")
    assert len(lines) == 3
    assert "10.0.0.1:50000 > 10.0.0.2:443" in lines[0] and "→5p" in lines[0] and "←4p" in lines[0] and "CLOSED" in lines[0]
    assert "10.0.0.1:50002 > 10.0.0.2:22" in lines[2] and "SYN_SENT" in lines[2] and "←0p/0B" in lines[2]
    assert "フロー 3 件" in cap.err and "SHUTDOWN 3" in cap.err and "応答を見なかったフロー: 1 件" in cap.err


def test_flows_sort_limit_and_filter(capture: Path, capsys) -> None:
    assert pcaptool.main(["flows", str(capture), "--sort", "bytes", "-n", "1"]) == 0
    out = capsys.readouterr().out.strip().split("\n")
    assert len(out) == 1 and "10.0.0.1:50001" in out[0]  # 5000 バイトの方が大きい
    assert pcaptool.main(["flows", str(capture), "-f", "port 22"]) == 0
    out = capsys.readouterr().out.strip().split("\n")
    assert len(out) == 1 and ":22" in out[0]


def test_flows_json_lines(capture: Path, capsys) -> None:
    assert pcaptool.main(["flows", str(capture), "--json"]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.strip().split("\n")]
    assert [r["client_port"] for r in rows] == [50000, 50001, 50002]
    assert rows[1]["c2s_payload"] == 5000 and rows[0]["tcp_state"] == "CLOSED" and rows[2]["answered"] is False


def test_flows_idle_option_ends_flows_before_the_file_ends(tmp_path: Path, capsys) -> None:
    open_flow = [raw(tcp_frame(True, SYN, seq=1), 0), raw(tcp_frame(False, SYN | ACK, seq=9, ack=2), 0.001),
                 raw(tcp_frame(True, ACK, seq=2, ack=10), 0.002)]  # 成立したまま、閉じない
    later = [raw(tcp_frame(True, ACK, seq=1, cport=50009), 5), raw(tcp_frame(True, ACK, seq=1, cport=50009), 5.1)]
    path = tmp_path / "idle.pcap"
    with PcapWriter(path) as w:
        for f in open_flow + later:
            w.write(f)
    assert pcaptool.main(["flows", str(path), "--idle", "1"]) == 0
    assert "IDLE_TIMEOUT 1" in capsys.readouterr().err  # 5 秒後のパケットで時計が進み、無通信 1 秒を超えた最初のフローが終わる
    assert pcaptool.main(["flows", str(path)]) == 0
    assert "IDLE_TIMEOUT" not in capsys.readouterr().err  # 既定の 300 秒なら終わらない


def test_flows_loopback_iface_drops_the_in_copies(tmp_path: Path, capsys) -> None:
    frames = []
    for f in session(cport=50000):
        frames.append(raw(f.data, (f.ts_ns - BASE) / 1e9, direction=Direction.OUT, iface="lo"))
        frames.append(raw(f.data, (f.ts_ns - BASE) / 1e9, direction=Direction.IN, iface="lo"))
    path = tmp_path / "lo.pcapng"
    with PcapNgWriter(path) as w:
        for f in frames:
            w.write(f)
    assert pcaptool.main(["flows", str(path)]) == 0
    doubled = capsys.readouterr().out
    assert "→10p" in doubled and "←8p" in doubled  # 重複を除かないと 2 倍に数える
    assert pcaptool.main(["flows", str(path), "--loopback-iface", "lo"]) == 0
    cap = capsys.readouterr()
    assert "→5p" in cap.out and "←4p" in cap.out and "lo の IN 側 9" in cap.err


@pytest.mark.parametrize("args", [["-n", "0"], ["--idle", "0"], ["--active-timeout", "-5"]])
def test_flows_rejects_bad_arguments(capture: Path, capsys, args) -> None:
    assert pcaptool.main(["flows", str(capture), *args]) == 1
    assert capsys.readouterr().err.startswith("エラー")


def test_flows_missing_file_and_bad_filter(tmp_path: Path, capture: Path, capsys) -> None:
    assert pcaptool.main(["flows", str(tmp_path / "none.pcap")]) == 1
    assert pcaptool.main(["flows", str(capture), "-f", "port and and"]) == 1
    assert capsys.readouterr().err.count("エラー") == 2


def test_flows_config_is_the_documented_default() -> None:
    c = FlowConfig()
    assert (c.tcp_idle_timeout_s, c.other_idle_timeout_s, c.unanswered_timeout_s, c.closed_linger_s, c.active_timeout_s) == (300, 60, 30, 10, 1800)
