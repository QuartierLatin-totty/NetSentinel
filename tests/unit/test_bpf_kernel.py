"""BPF フィルタを実際のカーネルに取り付けて確かめる統合テスト(lo、CAP_NET_RAW が必要)。

方法: 細工した Ethernet フレーム(pktbuilder.CORPUS)を lo に注入し、フィルタ付きのエンジンが
受信したものを集める。それを、インタプリタ(run_filter)の判定および人間が書いた期待値表と突き合わせる。
「自作コンパイラ + 自作インタプリタ」だけでは、両者が同じ思い違いをしていても気づけない。
カーネルは独立した第三者。
"""

from __future__ import annotations

import socket
import time

import pytest
from capture_env import inject_frames, requires_capture
from filter_cases import CASES
from pktbuilder import CORPUS

from netsentinel.bpf import BpfInsn, compile_filter, run_filter
from netsentinel.bpf import program as P
from netsentinel.capture.engines import AfPacketEngine
from netsentinel.capture.engines.afpacket_engine import attach_bpf
from netsentinel.core.models import LinkType

pytestmark = requires_capture

MARK = bytes.fromhex("02aabbccdd")  # 注入フレームの送信元 MAC の先頭5バイト。6バイト目はパケット番号
SNAPLEN = 128


def marked(frame: bytes, index: int) -> bytes:
    """送信元 MAC を (MARK + 番号) に書き換える。lo の他の通信と見分け、どれが届いたかを特定するため。"""
    return frame[:6] + MARK + bytes([index]) + frame[12:]


def drain(engine: AfPacketEngine) -> set[int]:
    """キューに溜まっている注入フレームを読み切り、届いたパケット番号の集合を返す。"""
    seen: set[int] = set()
    while (frame := engine.recv(timeout=0.05)) is not None:
        if frame.data[6:11] == MARK:
            seen.add(frame.data[11])
    return seen


@pytest.mark.parametrize("expr", list(CASES), ids=[repr(e) for e in CASES])
def test_kernel_filter_agrees_with_interpreter_and_expected_table(expr: str) -> None:
    frames = [marked(p.frame, i) for i, p in enumerate(CORPUS)]
    program = compile_filter(expr, link_type=LinkType.ETHERNET, snaplen=SNAPLEN)

    by_interpreter = {i for i, f in enumerate(frames) if run_filter(program, f) > 0}
    assert {CORPUS[i].name for i in by_interpreter} == CASES[expr]  # インタプリタ = 期待値表

    with AfPacketEngine("lo", snaplen=SNAPLEN, bpf_filter=expr) as engine:
        inject_frames(frames)
        by_kernel = drain(engine)

    assert {CORPUS[i].name for i in by_kernel} == CASES[expr], "カーネルの判定が期待値表と異なる"
    assert by_kernel == by_interpreter


def test_filter_is_effective_from_the_first_frame() -> None:
    """bind の前に取り付けるので、フィルタに合わないフレームが1つも混ざらないこと。"""
    frames = [marked(p.frame, i) for i, p in enumerate(CORPUS)]
    with AfPacketEngine("lo", snaplen=SNAPLEN, bpf_filter="icmp6") as engine:
        inject_frames(frames)
        received = []
        while (f := engine.recv(timeout=0.05)) is not None:
            if f.data[6:11] == MARK:
                received.append(f)
    assert {CORPUS[f.data[11]].name for f in received} == {"icmp6"}


def test_kernel_stats_count_only_frames_that_passed_the_filter() -> None:
    with AfPacketEngine("lo", snaplen=SNAPLEN, bpf_filter="icmp6") as engine:
        inject_frames([marked(p.frame, i) for i, p in enumerate(CORPUS)])
        drain(engine)
        stats = engine.stats()
    # 通過したのは icmp6 の OUT(+ 場合により IN)のみ。全 14 フレームがカウントされたら、フィルタが効いていない
    assert 1 <= stats.kernel_seen < len(CORPUS)
    assert stats.kernel_drops == 0


def test_wire_len_is_preserved_when_filter_truncates_frames() -> None:
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        rx.bind(("127.0.0.1", 0))
        port = rx.getsockname()[1]
        with AfPacketEngine("lo", snaplen=64, bpf_filter=f"udp port {port}") as engine:
            tx.sendto(b"A" * 400, ("127.0.0.1", port))
            frames = []
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline and len(frames) < 2:
                if (f := engine.recv(timeout=0.1)) is not None:
                    frames.append(f)
    finally:
        rx.close()
        tx.close()
    assert len(frames) == 2  # OUT と IN
    for f in frames:
        assert f.cap_len == 64  # フィルタの RET snaplen で切り詰められた
        assert f.wire_len == 14 + 20 + 8 + 400  # 元の長さは保たれる


def test_engine_exposes_the_attached_program() -> None:
    with AfPacketEngine("lo", snaplen=SNAPLEN, bpf_filter="tcp port 443") as engine:
        assert engine.bpf_program == compile_filter("tcp port 443", link_type=LinkType.ETHERNET, snaplen=SNAPLEN)
    with AfPacketEngine("lo") as engine:
        assert engine.bpf_program is None


def test_blank_filter_means_no_filter() -> None:
    with AfPacketEngine("lo", bpf_filter="   ") as engine:
        assert engine.bpf_program is None


def test_kernel_rejects_an_invalid_program() -> None:
    """カーネルは取り付け時に命令列を検証する。RET で終わらないプログラムは EINVAL。"""
    bad = (BpfInsn(P.BPF_LD | P.BPF_W | P.BPF_ABS, k=0),)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as sock, pytest.raises(OSError):
        attach_bpf(sock, bad)
