"""pcaptool(info / filter / record)のテスト。record は、プロセス内の agent(偽エンジン)と実際の IPC で通す。"""

from __future__ import annotations

import os
import signal
import socket
import stat
import threading
import time
from pathlib import Path

import pytest
from conftest import wait_for
from fake_engine import FakeEngine, make_frames
from filter_cases import CASES
from pcap_builders import classic_file
from pktbuilder import CORPUS

from netsentinel.cli import pcaptool
from netsentinel.ipc.client import AgentClient
from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.pcap import PcapNgWriter, PcapReader, PcapWriter


def corpus_file(path: Path, *, pcapng: bool = False) -> Path:
    writer = PcapNgWriter(path) if pcapng else PcapWriter(path)
    with writer:
        for i, p in enumerate(CORPUS):
            writer.write(RawFrame(ts_ns=1_700_000_000 * 10**9 + i * 1_000_000, data=p.frame, wire_len=len(p.frame) + 10,
                                  cap_len=len(p.frame), ifindex=1, link_type=LinkType.ETHERNET,
                                  direction=Direction.IN if i % 2 else Direction.OUT, iface="eth0"))
    return path


def names_in(path: Path) -> list[str]:
    by_frame = {p.frame: p.name for p in CORPUS}
    with PcapReader(path) as r:
        return [by_frame[f.data] for f in r]


# ============ info ============


def test_info_summarizes_a_classic_file(tmp_path: Path, capsys) -> None:
    path = corpus_file(tmp_path / "a.pcap")
    assert pcaptool.main(["info", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"フレーム数   : {len(CORPUS)}" in out and "ナノ秒" in out and "ETHERNET" in out
    assert "2023-11-14 22:13:20.000Z" in out  # 1_700_000_000 = 2023-11-14 22:13:20 UTC
    assert "切り詰め 10" not in out  # wire_len は cap_len より 10 大きい: 全体では(10 × 件数)B の差が出る
    assert f"切り詰め {10 * len(CORPUS)} B" in out


def test_info_pcapng_shows_directions_and_interfaces(tmp_path: Path, capsys) -> None:
    assert pcaptool.main(["info", str(corpus_file(tmp_path / "a.pcapng", pcapng=True))]) == 0
    out = capsys.readouterr().out
    assert "pcapng" in out and "'eth0': %d" % len(CORPUS) in out and "IN" in out and "OUT" in out


def test_info_warns_about_truncated_file(tmp_path: Path, capsys) -> None:
    path = tmp_path / "t.pcap"
    path.write_bytes(classic_file([(1, 0, b"x" * 40, 40), (2, 0, b"y" * 40, 40)])[:-5])
    assert pcaptool.main(["info", str(path)]) == 0
    assert "途中で切れています" in capsys.readouterr().out


def test_info_on_garbage_and_missing_files(tmp_path: Path, capsys) -> None:
    junk = tmp_path / "junk"
    junk.write_bytes(b"this is not a capture file")
    assert pcaptool.main(["info", str(junk)]) == 1
    assert "pcap / pcapng ではありません" in capsys.readouterr().err
    assert pcaptool.main(["info", str(tmp_path / "nope.pcap")]) == 1  # 存在しないパスも、トレースバックではなく 1 行のエラー
    assert "nope.pcap" in capsys.readouterr().err


# ============ filter ============


@pytest.mark.parametrize("expression", ["tcp port 443", "udp or icmp", "not ip", "host 10.0.0.1"])
def test_filter_writes_exactly_the_matching_frames(tmp_path: Path, capsys, expression: str) -> None:
    src = corpus_file(tmp_path / "in.pcap")
    out = tmp_path / "out.pcap"
    assert pcaptool.main(["filter", str(src), str(out), "-f", expression]) == 0
    expected = CASES.get(expression)
    if expected is not None:
        assert names_in(out) == [p.name for p in CORPUS if p.name in expected] if out.exists() else not expected
    summary = capsys.readouterr().out
    assert "一致" in summary and "除外" in summary


def test_filter_matches_table_and_converts_format_keeping_timestamps(tmp_path: Path) -> None:
    src = corpus_file(tmp_path / "in.pcap")
    out = tmp_path / "out.pcapng"
    assert pcaptool.main(["filter", str(src), str(out), "-f", "tcp port 443", "--format", "pcapng"]) == 0
    assert names_in(out) == [p.name for p in CORPUS if p.name in CASES["tcp port 443"]]
    with PcapReader(src) as a, PcapReader(out) as b:
        original = {f.data: f.ts_ns for f in a}
        assert all(original[f.data] == f.ts_ns for f in b)


def test_filter_with_bad_expression_fails_before_touching_the_output(tmp_path: Path, capsys) -> None:
    src = corpus_file(tmp_path / "in.pcap")
    assert pcaptool.main(["filter", str(src), str(tmp_path / "out.pcap"), "-f", "tcp port abc"]) == 1
    assert "ポート番号" in capsys.readouterr().err and not (tmp_path / "out.pcap").exists()


def test_filter_refuses_to_overwrite_and_reports_no_match(tmp_path: Path, capsys) -> None:
    src = corpus_file(tmp_path / "in.pcap")
    (tmp_path / "taken.pcap").write_bytes(b"keep me")
    assert pcaptool.main(["filter", str(src), str(tmp_path / "taken.pcap")]) == 1
    assert (tmp_path / "taken.pcap").read_bytes() == b"keep me"
    capsys.readouterr()
    assert pcaptool.main(["filter", str(src), str(tmp_path / "none.pcap"), "-f", "port 9999"]) == 0
    assert "ファイルは作っていません" in capsys.readouterr().out and not (tmp_path / "none.pcap").exists()


def test_filter_exit_code_reflects_a_failing_sink(tmp_path: Path, capsys, monkeypatch) -> None:
    """パイプラインは sink の失敗を隔離して続行するが、CLI は「保存できなかった」ことを成功と言ってはいけない。"""
    def boom(self, batch) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(pcaptool.PcapSink, "handle", boom)
    src = corpus_file(tmp_path / "in.pcap")
    assert pcaptool.main(["filter", str(src), str(tmp_path / "out.pcap")]) == 1
    assert "書き込みに失敗" in capsys.readouterr().err


# ============ record(agent は同じプロセス内のスレッド、通信は本物の AF_UNIX) ============


def agent_state(env) -> str:
    """別の接続から、agent のキャプチャ状態を尋ねる(CLI が終わったあと、agent が止まっているかの確認)。"""
    with AgentClient(env.run_dir / "control.sock") as client:
        return client.status().state


def record_args(env, out: Path, *extra: str, iface: str = "fake0") -> list[str]:
    return ["record", "--run-dir", str(env.run_dir), "--agent-uid", str(os.geteuid()), "-i", iface, "-o", str(out), *extra]


def test_record_saves_frames_until_count_and_reports_summary(make_env, tmp_path: Path, capsys) -> None:
    env = make_env(engines=[FakeEngine(make_frames(500, size=120))], connect=False)
    out = tmp_path / "rec.pcap"
    assert pcaptool.main(record_args(env, out, "--count", "200", "--snaplen", "120")) == 0
    text = capsys.readouterr().out
    with PcapReader(out) as r:
        frames = list(r)
    assert 200 <= len(frames) <= 500 and "取りこぼし: カーネル 0 / agent 0 / core キュー 0" in text
    assert [int.from_bytes(f.data[:4], "big") for f in frames] == list(range(len(frames)))  # 欠けなし・順序どおり
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert wait_for(lambda: agent_state(env) == "idle")  # CLI の終了とともに agent のキャプチャも止まった


def test_record_duration_stops_an_endless_capture(make_env, tmp_path: Path, capsys) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    started = time.monotonic()
    assert pcaptool.main(record_args(env, tmp_path / "d.pcap", "--duration", "0.4")) == 0
    assert 0.35 <= time.monotonic() - started < 5
    with PcapReader(tmp_path / "d.pcap") as r:
        assert len(list(r)) > 10
    assert wait_for(lambda: agent_state(env) == "idle")


def test_record_pcapng_keeps_direction_and_interface_name_resolved_by_core(make_env, tmp_path: Path) -> None:
    env = make_env(engines=[FakeEngine(make_frames(40), kernel_drops=0)], connect=False)
    out = tmp_path / "x.pcapng"
    assert pcaptool.main(record_args(env, out, "--count", "40", "--format", "pcapng")) == 0
    with PcapReader(out) as r:
        frames = list(r)
    assert {f.direction for f in frames} == {Direction.IN, Direction.OUT}
    assert {f.iface for f in frames} == {socket.if_indextoname(1)}  # 名前は core(CLI)側が ifindex から解決して、ファイルに残る


def test_record_rotation_creates_numbered_files_and_prunes(make_env, tmp_path: Path, capsys) -> None:
    env = make_env(engines=[FakeEngine(make_frames(2000, size=200))], connect=False)
    out = tmp_path / "cap" / "lan.pcap"
    assert pcaptool.main(record_args(env, out, "--count", "2000", "--max-bytes", "20000", "--max-files", "3")) == 0
    files = sorted(p.name for p in out.parent.iterdir())
    assert len(files) == 3 and files == sorted(files) and files[0] > "lan-00001.pcap"  # 古い方が削除されている
    assert "古い" in capsys.readouterr().out


def test_record_exit_code_reflects_a_failing_sink(make_env, tmp_path: Path, capsys, monkeypatch) -> None:
    def boom(self, batch) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(pcaptool.PcapSink, "handle", boom)
    env = make_env(engines=[FakeEngine(make_frames(50))], connect=False)
    assert pcaptool.main(record_args(env, tmp_path / "x.pcap", "--duration", "0.5")) == 1
    assert "保存に失敗" in capsys.readouterr().err


def test_record_reports_agent_rejections_with_exit_code_1(make_env, tmp_path: Path, capsys) -> None:
    env = make_env(connect=False)
    assert pcaptool.main(record_args(env, tmp_path / "x.pcap", iface="other0")) == 1
    assert "not_allowed" in capsys.readouterr().err
    assert not (tmp_path / "x.pcap").exists()


def test_record_without_agent_fails_cleanly(tmp_path: Path, capsys) -> None:
    assert pcaptool.main(["record", "--run-dir", str(tmp_path / "nothing"), "-i", "lo", "-o", str(tmp_path / "x.pcap")]) == 1
    assert "agent との通信に失敗" in capsys.readouterr().err


def test_record_keeps_what_it_saved_when_the_agent_dies(make_env, tmp_path: Path, capsys) -> None:
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    threading.Timer(0.5, env.server.close).start()  # 録画の途中で agent が消える
    code = pcaptool.main(record_args(env, tmp_path / "x.pcap", "--duration", "10"))
    assert code == 1
    captured = capsys.readouterr()
    assert "途中で失敗" in captured.err and "保存:" in captured.out
    with PcapReader(tmp_path / "x.pcap") as r:
        assert len(list(r)) > 0  # そこまでの分は読める


def test_record_restores_signal_handlers_and_sigint_stops_cleanly(make_env, tmp_path: Path) -> None:
    before = signal.getsignal(signal.SIGINT)
    env = make_env(engines=[FakeEngine(infinite=True)], connect=False)
    threading.Timer(0.4, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
    assert pcaptool.main(record_args(env, tmp_path / "s.pcap")) == 0  # Ctrl-C は正常終了(KeyboardInterrupt にならない)
    assert signal.getsignal(signal.SIGINT) == before
    assert wait_for(lambda: agent_state(env) == "idle")


@pytest.mark.parametrize("extra", [["--count", "0"], ["--duration", "-1"], ["--max-files", "2"], ["--max-bytes", "10"]])
def test_record_rejects_invalid_limits(make_env, tmp_path: Path, extra: list[str], capsys) -> None:
    env = make_env(connect=False)
    assert pcaptool.main(record_args(env, tmp_path / "x.pcap", *extra)) == 1
    assert capsys.readouterr().err
