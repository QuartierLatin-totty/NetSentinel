"""WebSocket のフレームの読み書き(wsproto)。RFC の例・厳格さ・分割に依らないこと・ファジング。"""

from __future__ import annotations

import random

import pytest
from api_helpers import client_frame

from netsentinel.api import wsproto as w


def read_all(data: bytes, max_message: int = 4096, chunk: int | None = None) -> list[w.WsEvent]:
    r = w.FrameReader(max_message)
    if chunk is None:
        return r.feed(data)
    out: list[w.WsEvent] = []
    for i in range(0, len(data), chunk):
        out += r.feed(data[i:i + chunk])
    return out


def violation(data: bytes, max_message: int = 4096) -> w.WsProtocolError:
    with pytest.raises(w.WsProtocolError) as ei:
        read_all(data, max_message)
    return ei.value


# ---------------------------------------------------------------- 握手
def test_accept_key_matches_the_rfc_example() -> None:
    assert w.accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="  # RFC 6455 §1.3


@pytest.mark.parametrize("key,ok", [
    ("dGhlIHNhbXBsZSBub25jZQ==", True), (None, False), ("", False), ("dGhlIHNhbXBsZSBub25jZQ=", False),  # 長さ違い
    ("dGhlIHNhbXBsZSBub25jZQ$=", False), ("AAAAAAAAAAAAAAAAAAAAAA==", True), ("AAAAAAAAAAAAAAAAAAAAAAAA", False),  # 17 バイト
    ("dGhlIHNhbXBsZSBub25jZQ==\n", False),
])
def test_client_key_validation(key, ok) -> None:
    assert w.valid_client_key(key) is ok


# ---------------------------------------------------------------- 書く
@pytest.mark.parametrize("n", [0, 1, 125, 126, 127, 65535, 65536, 70000])
def test_encode_frame_lengths_round_trip(n) -> None:
    payload = bytes(i % 251 for i in range(n))
    frame = w.encode_frame(w.OP_TEXT if n else w.OP_BINARY, payload)
    assert frame[0] == 0x80 | (w.OP_TEXT if n else w.OP_BINARY)
    if n < 126:
        assert frame[1] == n and frame[2:] == payload
    elif n < 65536:
        assert frame[1] == 126 and int.from_bytes(frame[2:4], "big") == n and frame[4:] == payload
    else:
        assert frame[1] == 127 and int.from_bytes(frame[2:10], "big") == n and frame[10:] == payload


def test_encode_control_frames() -> None:
    assert w.encode_frame(w.OP_PING, b"ab") == b"\x89\x02ab"
    with pytest.raises(ValueError):
        w.encode_frame(w.OP_PING, b"x" * 126)
    close = w.encode_close(1001, "bye")
    assert close == b"\x88\x05\x03\xe9bye"
    assert len(w.encode_close(1000, "あ" * 100)) <= 2 + 125  # 理由は 123 バイトまで(制御フレームの上限に収まる)


# ---------------------------------------------------------------- 読む: 正常
def test_reads_masked_text_ping_pong_close() -> None:
    data = (client_frame(0x1, "こんにちは".encode()) + client_frame(0x9, b"p") + client_frame(0xA, b"q")
            + client_frame(0x8, (1000).to_bytes(2, "big") + b"done"))
    assert read_all(data) == [w.WsEvent("text", text="こんにちは"), w.WsEvent("ping", payload=b"p"), w.WsEvent("pong", payload=b"q"),
                              w.WsEvent("close", code=1000, reason="done")]


def test_close_without_code_and_events_stop_after_close() -> None:
    ev = read_all(client_frame(0x8) + client_frame(0x1, b"x"))
    assert ev == [w.WsEvent("close")]  # close のあとのものは読まない


@pytest.mark.parametrize("n", [0, 1, 125, 126, 4000])
def test_text_of_all_length_classes(n) -> None:
    text = "a" * n
    assert read_all(client_frame(0x1, text.encode())) == [w.WsEvent("text", text=text)]


def test_fragmented_message_with_interleaved_control_frames() -> None:
    data = (client_frame(0x1, b"hel", fin=False) + client_frame(0x9, b"x") + client_frame(0x0, b"lo ", fin=False)
            + client_frame(0x0, "世界".encode(), fin=True))
    assert read_all(data) == [w.WsEvent("ping", payload=b"x"), w.WsEvent("text", text="hello 世界")]


def test_a_multibyte_character_split_across_fragments_is_decoded_once_complete() -> None:
    raw = "世".encode()
    data = client_frame(0x1, raw[:1], fin=False) + client_frame(0x0, raw[1:])
    assert read_all(data) == [w.WsEvent("text", text="世")]


@pytest.mark.parametrize("chunk", [1, 2, 3, 5, 7])
def test_result_does_not_depend_on_how_the_bytes_arrive(chunk) -> None:
    data = (client_frame(0x1, b"a" * 200) + client_frame(0x9, b"zz") + client_frame(0x1, b"b", fin=False)
            + client_frame(0x0, b"c") + client_frame(0x8, (1001).to_bytes(2, "big")))
    assert read_all(data, chunk=chunk) == read_all(data)


# ---------------------------------------------------------------- 読む: 違反
@pytest.mark.parametrize("data,code", [
    (client_frame(0x1, b"x", mask=False), 1002),  # マスクなし
    (client_frame(0x1, b"x", rsv=1), 1002), (client_frame(0x1, b"x", rsv=4), 1002),  # 予約ビット
    (bytes([0x83, 0x80, 0, 0, 0, 0]), 1002), (bytes([0x8F, 0x80, 0, 0, 0, 0]), 1002),  # 未知の opcode
    (client_frame(0x1, b"x", force_len="16"), 1002),  # 最短でない長さ(16 ビット)
    (client_frame(0x1, b"x" * 200, force_len="64"), 1002),  # 最短でない長さ(64 ビット)
    (bytes([0x81, 0xFF]) + (1 << 63 | 70000).to_bytes(8, "big"), 1002),  # 最上位ビット
    (client_frame(0x9, b"x" * 126), 1002),  # 長すぎる制御フレーム
    (client_frame(0x9, b"x", fin=False), 1002), (client_frame(0x8, b"", fin=False), 1002),  # 断片化した制御フレーム
    (client_frame(0x0, b"x"), 1002),  # 始まりのない続き
    (client_frame(0x1, b"a", fin=False) + client_frame(0x1, b"b"), 1002),  # 途中に新しいメッセージ
    (client_frame(0x8, b"\x03"), 1002),  # close の中身が 1 バイト
    (client_frame(0x8, (1005).to_bytes(2, "big")), 1002), (client_frame(0x8, (999).to_bytes(2, "big")), 1002),  # 使えない番号
    (client_frame(0x8, (5000).to_bytes(2, "big")), 1002),
    (client_frame(0x2, b"x"), 1003),  # binary
    (client_frame(0x1, b"\xff\xfe"), 1007), (client_frame(0x1, b"a\xc0\x80"), 1007),  # UTF-8 でない(過長表現も)
    (client_frame(0x1, b"\xed\xa0\x80"), 1007),  # サロゲート
    (client_frame(0x8, (1000).to_bytes(2, "big") + b"\xff"), 1007),  # close の理由が UTF-8 でない
    (client_frame(0x1, b"x" * 5000), 1009),
])
def test_protocol_violations_are_rejected_with_the_right_code(data, code) -> None:
    assert violation(data).code == code


def test_valid_close_codes_are_accepted() -> None:
    for code in (1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 3000, 4401, 4999):
        assert read_all(client_frame(0x8, code.to_bytes(2, "big"))) == [w.WsEvent("close", code=code)]


def test_oversize_is_rejected_from_the_header_without_waiting_for_the_payload() -> None:
    r = w.FrameReader(100)
    head = bytes([0x81, 0x80 | 126]) + (60000).to_bytes(2, "big")  # 本文はまだ 1 バイトも届いていない
    with pytest.raises(w.WsProtocolError) as ei:
        r.feed(head)
    assert ei.value.code == 1009 and r.buffered() <= len(head)


def test_fragments_total_size_is_limited() -> None:
    r = w.FrameReader(100)
    r.feed(client_frame(0x1, b"a" * 60, fin=False))
    with pytest.raises(w.WsProtocolError) as ei:
        r.feed(client_frame(0x0, b"a" * 60, fin=False))
    assert ei.value.code == 1009


def test_exactly_the_limit_is_allowed() -> None:
    assert read_all(client_frame(0x1, b"a" * 100), max_message=100) == [w.WsEvent("text", text="a" * 100)]
    assert violation(client_frame(0x1, b"a" * 101), max_message=100).code == 1009


# ---------------------------------------------------------------- ファジング
def test_random_bytes_only_ever_raise_protocol_errors_and_never_buffer_much() -> None:
    rng = random.Random(10)
    for _ in range(3000):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        r = w.FrameReader(256)
        try:
            for i in range(0, len(data), rng.randrange(1, 9)):
                r.feed(data[i:i + 8])
        except w.WsProtocolError as exc:
            assert 1000 <= exc.code < 5000 and exc.reason
        assert r.buffered() <= 10 + 4 + 256 + 8  # ヘッダ + マスク + 上限 + 今回の分


def test_mutated_valid_streams_never_crash() -> None:
    rng = random.Random(11)
    base = (client_frame(0x1, b'{"type":"auth","token":"x"}') + client_frame(0x9, b"p") + client_frame(0x1, b"ab", fin=False)
            + client_frame(0x0, b"cd") + client_frame(0x8, (1000).to_bytes(2, "big") + b"r"))
    for _ in range(4000):
        data = bytearray(base)
        for _ in range(rng.randrange(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            read_all(bytes(data), 64, chunk=rng.randrange(1, 12))
        except w.WsProtocolError:
            pass


def test_random_valid_message_sequences_round_trip() -> None:
    """独立に書いたクライアント側のエンコーダ(api_helpers)で作った、ランダムな正しいメッセージ列が、そのまま読める。"""
    rng = random.Random(12)
    for _ in range(300):
        expected, data = [], b""
        for _ in range(rng.randrange(1, 8)):
            kind = rng.choice(["text", "frag", "ping", "pong"])
            if kind == "text":
                t = "".join(rng.choice("abc世界😀\n\x00") for _ in range(rng.randrange(0, 150)))
                data += client_frame(0x1, t.encode())
                expected.append(w.WsEvent("text", text=t))
            elif kind == "frag":
                parts = [rng.choice("xyz世") * rng.randrange(1, 40) for _ in range(rng.randrange(2, 5))]
                raw = "".join(parts).encode()
                cuts = sorted(rng.sample(range(1, len(raw)), min(2, len(raw) - 1))) if len(raw) > 2 else []
                pieces = [raw[a:b] for a, b in zip([0, *cuts], [*cuts, len(raw)], strict=True)]
                for i, piece in enumerate(pieces):
                    data += client_frame(0x1 if i == 0 else 0x0, piece, fin=i == len(pieces) - 1)
                expected.append(w.WsEvent("text", text=raw.decode()))
            else:
                p = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 126)))
                data += client_frame(0x9 if kind == "ping" else 0xA, p)
                expected.append(w.WsEvent(kind, payload=p))
        assert read_all(data, 4096, chunk=rng.choice([None, 1, 3, 17])) == expected


# ---------------------------------------------------------------- 変異テストで見つかった穴(境界)
def test_unknown_opcode_in_the_middle_of_a_fragmented_message_is_not_a_continuation() -> None:
    r = w.FrameReader(4096)
    r.feed(client_frame(0x1, b"abc", fin=False))
    with pytest.raises(w.WsProtocolError) as ei:
        r.feed(bytes([0x83, 0x80 | 3, 0, 0, 0, 0]) + b"xyz")  # opcode 3 は未知。続きとして取り込んではいけない
    assert ei.value.code == 1002


def test_non_minimal_length_encoding_boundaries() -> None:
    assert violation(client_frame(0x1, b"x" * 125, force_len="16")).code == 1002  # 125 は 7 ビットで書ける
    assert read_all(client_frame(0x1, b"x" * 126, force_len="16")) == [w.WsEvent("text", text="x" * 126)]  # 126 は 16 ビットが最短
    assert violation(client_frame(0x1, b"x" * 65535, force_len="64"), max_message=70000).code == 1002  # 65535 は 16 ビットで書ける
    ev = read_all(client_frame(0x1, b"x" * 65536, force_len="64"), max_message=70000)
    assert ev == [w.WsEvent("text", text="x" * 65536)]  # 65536 は 64 ビットが最短


def test_fragment_total_boundary_is_exact() -> None:
    r = w.FrameReader(100)
    r.feed(client_frame(0x1, b"a" * 60, fin=False))
    assert r.feed(client_frame(0x0, b"a" * 40)) == [w.WsEvent("text", text="a" * 100)]  # ちょうど上限
    r2 = w.FrameReader(100)
    r2.feed(client_frame(0x1, b"a" * 60, fin=False))
    with pytest.raises(w.WsProtocolError) as ei:
        r2.feed(client_frame(0x0, b"a" * 41))  # 1 バイト超過
    assert ei.value.code == 1009
