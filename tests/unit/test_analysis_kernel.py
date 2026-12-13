"""実カーネル(lo)を通ったパケットを解析する統合テスト(CAP_NET_RAW が必要)。

手組みのパケットだけでは、「自分の理解した仕様」を自分で確かめているだけになる。ここでは本物の TCP/UDP スタックが
作ったパケットを AF_PACKET で受け取り、(1) 人間が決められる正解(送ったバイト数、ポート、SYN→SYN/ACK→ACK の seq/ack の関係)と、
(2) 2 つの実装(summarize / dissect)の一致を確かめる。
lo では、1 つのパケットが OUT と IN の 2 回見える(カーネルの仕様)ので、方向で分けて数える。
"""

from __future__ import annotations

import socket
import threading
import time

import pytest
from capture_env import requires_capture

from netsentinel.analysis import dissect, parse_dns, summarize
from netsentinel.capture.engines import AfPacketEngine
from netsentinel.core.models import Direction, RawFrame
from netsentinel.core.models.packet import (
    F_MALFORMED,
    F_TRUNCATED,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_SYN,
)

pytestmark = requires_capture


def drain(engine: AfPacketEngine, quiet_s: float = 0.15) -> list[RawFrame]:
    frames: list[RawFrame] = []
    while (f := engine.recv(timeout=quiet_s)) is not None:
        frames.append(f)
    return frames


def tcp_session(total: int, snaplen: int) -> tuple[int, int, list[RawFrame]]:
    """lo 上で、client が total バイトを送り、server が 2 バイトで返す。(client_port, server_port, 捕まえたフレーム)"""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    server_port = srv.getsockname()[1]

    def serve() -> None:
        conn, _ = srv.accept()
        got = 0
        while got < total:
            chunk = conn.recv(1 << 16)
            if not chunk:
                break
            got += len(chunk)
        conn.sendall(b"ok")
        conn.close()

    thread = threading.Thread(target=serve)
    thread.start()
    with AfPacketEngine("lo", snaplen=snaplen, bpf_filter=f"tcp port {server_port}") as engine:
        client = socket.create_connection(("127.0.0.1", server_port))
        client_port = client.getsockname()[1]
        client.sendall(b"x" * total)
        assert client.recv(2) == b"ok"
        client.close()
        thread.join(5)
        srv.close()
        frames = drain(engine)
    return client_port, server_port, frames


@pytest.fixture(scope="module")
def session():
    return tcp_session(total=300_000, snaplen=128)


def test_handshake_flags_and_seq_ack_relationship(session) -> None:
    cport, sport, frames = session
    out = [summarize(f) for f in frames if f.direction == Direction.OUT]
    syn, synack, ack = out[0], out[1], out[2]
    assert (syn.sport, syn.dport, syn.tcp_flags) == (cport, sport, TCP_SYN)
    assert (synack.sport, synack.dport, synack.tcp_flags) == (sport, cport, TCP_SYN | TCP_ACK)
    assert synack.tcp_ack == (syn.tcp_seq + 1) & 0xFFFFFFFF  # SYN は seq を 1 消費する
    assert ack.tcp_flags == TCP_ACK and ack.tcp_seq == (syn.tcp_seq + 1) & 0xFFFFFFFF
    assert ack.tcp_ack == (synack.tcp_seq + 1) & 0xFFFFFFFF
    assert syn.src_ip == "127.0.0.1" and syn.proto == PROTO_TCP and syn.ip_version == 4 and syn.ttl == 64


def test_payload_len_sums_to_bytes_sent_even_when_snaplen_cuts_the_payload(session) -> None:
    cport, sport, frames = session
    for direction in (Direction.OUT, Direction.IN):
        mine = [summarize(f) for f in frames if f.direction == direction]
        client_to_server = [s for s in mine if s.sport == cport]
        assert sum(s.payload_len for s in client_to_server) == 300_000, direction
        assert sum(s.payload_len for s in mine if s.sport == sport) == 2
    big = [s for s in map(summarize, frames) if s.payload_len > 1000]
    assert big and all(s.cap_len == 128 and s.wire_len > s.cap_len for s in big)  # 本当に切られている
    assert not any(s.flags & (F_TRUNCATED | F_MALFORMED) for s in map(summarize, frames))  # ヘッダが入っていれば、切れ扱いにしない


def test_tcp_sequence_numbers_are_contiguous_per_direction(session) -> None:
    cport, _, frames = session
    data = [summarize(f) for f in frames if f.direction == Direction.OUT]
    data = [s for s in data if s.sport == cport and s.payload_len]
    for prev, cur in zip(data, data[1:]):
        assert cur.tcp_seq == (prev.tcp_seq + prev.payload_len) & 0xFFFFFFFF  # 欠けも重複もない


def test_connection_ends_with_fin_in_both_directions(session) -> None:
    cport, sport, frames = session
    out = [summarize(f) for f in frames if f.direction == Direction.OUT]
    assert any(s.tcp_flags & TCP_FIN and s.sport == cport for s in out)
    assert any(s.tcp_flags & TCP_FIN and s.sport == sport for s in out)


def test_summarize_and_dissect_agree_on_real_traffic(session) -> None:
    _, _, frames = session
    assert frames
    for f in frames:
        assert dissect(f).summary == summarize(f)


def test_in_and_out_copies_have_identical_headers(session) -> None:
    _, _, frames = session
    outs = [summarize(f) for f in frames if f.direction == Direction.OUT]
    ins = [summarize(f) for f in frames if f.direction == Direction.IN]
    assert len(outs) == len(ins)
    key = lambda s: (s.src, s.dst, s.sport, s.dport, s.tcp_seq, s.tcp_ack, s.tcp_flags, s.payload_len)  # noqa: E731
    assert sorted(map(key, outs)) == sorted(map(key, ins))


def test_a_snaplen_that_cuts_the_tcp_header_is_flagged() -> None:
    # snaplen 50 = Ethernet(14) + IPv4(20) + TCP の先頭 16 バイト → TCP ヘッダ(20)が入らない
    _, _, frames = tcp_session(total=1000, snaplen=50)
    summaries = [summarize(f) for f in frames]
    assert summaries and all(s.flags & F_TRUNCATED for s in summaries)
    assert all(s.sport == 0 and s.dport == 0 and not s.has_ports for s in summaries)  # 切れたヘッダの値は使わない
    assert all(s.payload_off == 0 and s.payload_len == 0 for s in summaries)  # L4 が読めないので、ペイロードの位置も不明
    assert all(s.proto == PROTO_TCP and s.src_ip == "127.0.0.1" and s.ttl == 64 for s in summaries)  # L3 までは読めている
    assert [dissect(f).summary for f in frames] == summaries


def udp_exchange(family: int, host: str, payload: bytes, snaplen: int = 512) -> tuple[int, int, list[RawFrame]]:
    rx = socket.socket(family, socket.SOCK_DGRAM)
    rx.bind((host, 0))
    rport = rx.getsockname()[1]
    tx = socket.socket(family, socket.SOCK_DGRAM)
    tx.bind((host, 0))
    tport = tx.getsockname()[1]
    with AfPacketEngine("lo", snaplen=snaplen, bpf_filter=f"udp port {rport}") as engine:
        tx.sendto(payload, (host, rport))
        assert rx.recv(65535) == payload
        time.sleep(0.05)
        frames = drain(engine)
    tx.close()
    rx.close()
    return tport, rport, frames


def test_ipv4_udp_fields() -> None:
    payload = bytes(range(200))
    tport, rport, frames = udp_exchange(socket.AF_INET, "127.0.0.1", payload)
    outs = [summarize(f) for f in frames if f.direction == Direction.OUT]
    assert len(outs) == 1
    s = outs[0]
    assert (s.proto, s.sport, s.dport, s.payload_len, s.ip_version) == (PROTO_UDP, tport, rport, 200, 4)
    assert frames[0].data[s.payload_off:s.payload_off + s.payload_len] == payload  # payload_off は、本当にペイロードの先頭


def test_ipv6_udp_fields() -> None:
    # (IPv6 の lo が無い環境では skip。IPv6 の解析自体は、手組みパケットのテストで網羅している)
    try:
        tport, rport, frames = udp_exchange(socket.AF_INET6, "::1", b"hello-v6")
    except OSError:
        pytest.skip("この環境の lo に IPv6 が無い")
    outs = [summarize(f) for f in frames if f.direction == Direction.OUT]
    assert len(outs) == 1
    s = outs[0]
    assert (s.ip_version, s.proto, s.sport, s.dport, s.payload_len) == (6, PROTO_UDP, tport, rport, 8)
    assert s.src_ip == "::1" and s.dst_ip == "::1" and s.ethertype == 0x86DD
    assert dissect(frames[0]).summary == summarize(frames[0])


def test_a_real_dns_query_on_the_wire_is_parsed() -> None:
    from dns_builders import simple_query
    query = simple_query("Probe.Example.org", 28, ident=0x5EED)
    _, _, frames = udp_exchange(socket.AF_INET, "127.0.0.1", query)
    s = summarize(next(f for f in frames if f.direction == Direction.OUT))
    message = parse_dns(frames[0].data[s.payload_off:s.payload_off + s.payload_len])
    assert message.id == 0x5EED and message.questions[0].name == "Probe.Example.org" and message.questions[0].type_name == "AAAA"
