"""TLS の ClientHello の解析(analysis/tls.py)。仕様から手で組んだバイト列、openssl の実際の出力、壊れた入力・ファズ。"""

from __future__ import annotations

import random
import shutil
import socket
import subprocess
import threading
from pathlib import Path

import pytest

from netsentinel.analysis import summarize
from netsentinel.analysis.tls import MAX_HELLO_BYTES, escape_bytes, looks_like_client_hello, parse_client_hello
from netsentinel.core.errors import TlsError, TlsIncomplete, TlsTooLarge
from netsentinel.pcap.reader import PcapReader
from tests.unit.tls_builders import GREASE, alpn_ext, client_hello, ext, groups_ext, handshake, hello_body, record, sni_ext, versions_ext

DATA = Path(__file__).parent / "data"


# ---------------------------------------------------------------- 仕様から手で組んだもの
def test_typical_client_hello_fields() -> None:
    raw = client_hello(sni="Example.COM", alpn=("h2", "http/1.1"), ciphers=(GREASE, 0x1301, 0xC02F))
    h = parse_client_hello(raw)
    assert h.record_version == 0x0301 and h.version == 0x0303
    assert h.sni == "Example.COM"  # 大文字小文字はそのまま
    assert h.alpn == ("h2", "http/1.1")
    assert h.versions == (0x0304, 0x0303)
    assert h.groups == (0x001D, 0x0017) and h.sig_algs == (0x0403, 0x0804)
    assert h.ciphers == (GREASE, 0x1301, 0xC02F)  # GREASE も、届いた順のまま(Step 20 で JA4 が除く)
    assert h.extensions == (0, 10, 13, 16, 43)
    assert h.ech is False and h.issues == () and h.wire_len == len(raw)


def test_ech_extension_is_flagged() -> None:
    assert parse_client_hello(client_hello(ech=True)).ech is True
    assert parse_client_hello(client_hello(ech=False)).ech is False


def test_no_sni_no_alpn_no_versions() -> None:
    h = parse_client_hello(client_hello(sni=None, alpn=(), versions=()))
    assert h.sni == "" and h.alpn == () and h.versions == ()


def test_no_extensions_at_all_is_valid_old_tls() -> None:
    raw = record(handshake(hello_body(extensions=None)))
    h = parse_client_hello(raw)
    assert h.extensions == () and h.sni == ""


def test_trailing_bytes_after_hello_in_same_record_are_noted_not_fatal() -> None:
    body = hello_body(extensions=sni_ext("a.test"))
    raw = record(handshake(body) + b"\x00\x00")
    h = parse_client_hello(raw)
    assert h.sni == "a.test" and any("余分" in i for i in h.issues)


def test_handshake_split_across_two_records() -> None:
    hs = handshake(hello_body(extensions=sni_ext("split.test") + alpn_ext("h2")))
    cut = 60
    raw = record(hs[:cut]) + record(hs[cut:])
    h = parse_client_hello(raw)
    assert h.sni == "split.test" and h.alpn == ("h2",) and h.wire_len == len(raw)
    with pytest.raises(TlsIncomplete) as ei:  # 2 つ目のレコードがまだ無い
        parse_client_hello(raw[:5 + cut])
    assert ei.value.needed > 5 + cut


def test_incomplete_reports_lower_bound_needed() -> None:
    raw = client_hello()
    for n in (0, 1, 3, 5, 8, 9, 40, len(raw) - 1):
        try:
            parse_client_hello(raw[:n])
        except TlsIncomplete as exc:
            assert exc.needed > n, n
        else:
            pytest.fail(f"{n} バイトで読めてはいけない")


def test_sni_is_escaped_and_length_limited() -> None:
    h = parse_client_hello(client_hello(sni=b"ev\x00il\n\\host\xff.test"))
    assert h.sni == "ev\\000il\\010\\092host\\255.test"
    assert "\x00" not in h.sni and "\n" not in h.sni
    long = parse_client_hello(client_hello(sni="a" * 300))
    assert len(long.sni) == 255 and any("255" in i for i in long.issues)


def test_alpn_escaped_and_limited_to_16() -> None:
    protos = tuple(f"p{i}" for i in range(20))
    h = parse_client_hello(client_hello(alpn=protos))
    assert len(h.alpn) == 16 and h.alpn[0] == "p0" and any("16" in i for i in h.issues)
    raw = client_hello(alpn=(), extra=ext(16, b"\x00\x05\x04h\x00\x01\xff"))
    assert parse_client_hello(raw).alpn == ("h\\000\\001\\255",)


def test_first_server_name_wins_when_duplicated() -> None:
    raw = client_hello(sni="first.test", extra=sni_ext("second.test"))
    assert parse_client_hello(raw).sni == "first.test"


def test_escape_bytes() -> None:
    assert escape_bytes(b"abc.example-1") == "abc.example-1"
    assert escape_bytes(b"a b") == "a\\032b"
    assert escape_bytes(b"") == ""
    assert escape_bytes("日本".encode()) == "\\230\\151\\165\\230\\156\\172"


@pytest.mark.parametrize("make", [
    lambda: client_hello(extra=ext(43, b"\x03\x03\x04\x00")),  # supported_versions の長さが奇数・合わない(拡張は読み飛ばす)
    lambda: client_hello(extra=ext(10, b"\x00\x03\x00\x1d\x00")),
    lambda: client_hello(extra=ext(13, b"\x00")),
    lambda: client_hello(sni=None, extra=ext(0, b"\x00\x09\x00\x00\x07abc")),  # 名前の長さが外にはみ出す
])
def test_bad_extension_body_is_skipped_with_issue(make) -> None:
    h = parse_client_hello(make())
    assert h.issues, "不備が記録される"
    assert h.sni in ("example.com", "") and h.extensions  # ほかの項目は使える
    assert h.ciphers == (0x1301, 0x1302, 0xC02F)


@pytest.mark.parametrize(("name", "raw"), [
    ("not-handshake", b"\x17\x03\x03\x00\x05hello"),
    ("bad-version", b"\x16\x04\x03\x00\x05hello"),
    ("bad-minor", b"\x16\x03\x09\x00\x05hello"),
    ("zero-record", b"\x16\x03\x01\x00\x00" + b"\x01\x00\x00\x00"),
    ("huge-record", record(b"x")[:3] + b"\x80\x00" + b"\x01" * 20),
    ("server-hello", record(handshake(hello_body(), htype=2))),
    ("short-hello", record(handshake(b"\x03\x03" + b"\x00" * 10))),
    ("sid-too-long", record(handshake(b"\x03\x03" + bytes(32) + bytes([200]) + bytes(250)))),
    ("odd-ciphers", record(handshake(b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x03\x13\x01\x00" + b"\x01\x00"))),
    ("zero-ciphers", record(handshake(b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x00" + b"\x01\x00" + b"\x00\x00"))),
    ("cipher-len-overflows", record(handshake(b"\x03\x03" + bytes(32) + b"\x00" + b"\xff\xfe" + b"\x13\x01" + b"\x01\x00"))),
    ("no-compression", record(handshake(b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01"))),
    ("zero-compression", record(handshake(b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x00" + b"\x00\x00"))),
    ("ext-len-overflows", record(handshake(hello_body(extensions=None) + b"\x01\x00" + b"\x00\x00\x00\x00"))),
    ("ext-header-truncated", record(handshake(hello_body(extensions=b"\x00\x00\x00")))),
    ("ext-item-overflows", record(handshake(hello_body(extensions=b"\x00\x00\x00\x09abc")))),
])
def test_malformed_raises_tls_error_only(name: str, raw: bytes) -> None:
    with pytest.raises(TlsError):
        parse_client_hello(raw)


def test_too_large_declared_length() -> None:
    raw = b"\x16\x03\x01\x40\x00" + b"\x01" + (MAX_HELLO_BYTES).to_bytes(3, "big") + b"\x00" * 100
    with pytest.raises(TlsTooLarge):
        parse_client_hello(raw)
    ok = parse_client_hello(client_hello(padding=7000))  # 8 KiB に収まる大きさは読める
    assert ok.sni == "example.com" and ok.wire_len < MAX_HELLO_BYTES


def test_too_many_records_is_bounded() -> None:
    hs = handshake(hello_body(extensions=sni_ext("a.test")))
    raw = b"".join(record(hs[i:i + 1]) for i in range(len(hs)))
    with pytest.raises(TlsError):
        parse_client_hello(raw)


def test_looks_like_client_hello() -> None:
    raw = client_hello()
    assert looks_like_client_hello(raw)
    assert looks_like_client_hello(b"xx" + raw, 2)
    assert not looks_like_client_hello(raw[:5]) and not looks_like_client_hello(b"")
    assert not looks_like_client_hello(b"\x16\x03\x05\x00\x10\x01")
    assert not looks_like_client_hello(b"\x16\x03\x03\x00\x10\x02")  # ServerHello
    assert not looks_like_client_hello(b"GET / HTTP/1.1\r\n")


def test_parse_accepts_memoryview_free_bytes_only_types() -> None:
    assert parse_client_hello(bytes(client_hello())).sni == "example.com"


# ---------------------------------------------------------------- 実際の openssl の出力
def _pcap_hellos():
    with PcapReader(DATA / "lo_openssl.pcap") as reader:
        for frame in reader:
            s = summarize(frame)
            if s.proto != 6 or not s.payload_off:
                continue
            d = frame.data[s.payload_off:s.payload_off + s.payload_len]
            if looks_like_client_hello(d):
                yield s, parse_client_hello(d)


def test_real_openssl_recording_matches_the_commands_used() -> None:
    """録画(tests/unit/data/lo_openssl.pcap)は、lo で `openssl s_client -servername ... -alpn ...` を 6 通り流したもの。"""
    got = [(h.sni, h.alpn, h.versions) for _, h in _pcap_hellos()]
    assert got == [
        ("example.com", ("h2", "http/1.1"), (0x0304, 0x0303)),
        ("www.example.org", (), ()),  # -tls1_2: supported_versions を送らない
        ("x.test", ("h3", "h2"), (0x0304,)),  # -tls1_3
        ("", (), (0x0304, 0x0303)),  # -servername 無し
        ("\\195\\188n\\195\\175.example", ("h2",), (0x0304, 0x0303)),  # UTF-8 の名前はエスケープされる
        ("big.example.com", (), (0x0304, 0x0303)),
    ]
    assert all(h.version == 0x0303 and h.record_version == 0x0301 and not h.issues for _, h in _pcap_hellos())


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl が無い")
def test_live_openssl_s_client_to_local_listener() -> None:
    """その場で `openssl s_client` を起動し、接続を受ける側で受け取ったバイト列を読む(権限もキャプチャも要らない)。"""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    got: list[bytes] = []

    def accept() -> None:
        conn, _ = srv.accept()
        conn.settimeout(5)
        try:
            got.append(conn.recv(65536))
        finally:
            conn.close()

    t = threading.Thread(target=accept)
    t.start()
    subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "live.example.net", "-alpn", "h2,http/1.1"],
                   input=b"", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)
    t.join(10)
    srv.close()
    assert got and looks_like_client_hello(got[0])
    h = parse_client_hello(got[0])
    assert h.sni == "live.example.net" and h.alpn == ("h2", "http/1.1") and 0x0304 in h.versions


# ---------------------------------------------------------------- ファズ: TlsError 以外の例外は 0
def test_fuzz_random_bytes_never_raise_other_than_tls_error() -> None:
    rnd = random.Random(1234)
    for _ in range(4000):
        n = rnd.randrange(0, 300)
        data = bytes(rnd.getrandbits(8) for _ in range(n))
        if rnd.random() < 0.5 and n >= 6:  # 先頭だけ、ClientHello らしくする
            data = b"\x16\x03" + bytes([rnd.randrange(0, 5)]) + data[3:]
        try:
            parse_client_hello(data)
        except TlsError:
            pass


def test_fuzz_mutated_real_hellos_never_raise_other_than_tls_error() -> None:
    rnd = random.Random(99)
    seeds = [client_hello(), client_hello(ech=True, padding=300), client_hello(sni=None, alpn=()),
             record(handshake(hello_body(extensions=None))), *(bytes(h_raw) for h_raw in _real_hello_bytes())]
    parsed_ok = 0
    for _ in range(6000):
        data = bytearray(rnd.choice(seeds))
        for _ in range(rnd.randrange(1, 6)):
            op = rnd.randrange(3)
            i = rnd.randrange(len(data))
            if op == 0:
                data[i] = rnd.getrandbits(8)
            elif op == 1:
                del data[i:i + rnd.randrange(1, 20)]
            else:
                data[i:i] = bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(1, 12)))
            if not data:
                data = bytearray(b"\x16")
        cut = rnd.randrange(0, len(data) + 1)
        for blob in (bytes(data), bytes(data[:cut])):
            try:
                parse_client_hello(blob)
                parsed_ok += 1
            except TlsError:
                pass
    assert parsed_ok > 100  # 変異が全部弾かれているだけ、ではないことの確認


def test_fuzz_every_truncation_and_single_byte_change() -> None:
    raw = client_hello(ech=True)
    for n in range(len(raw)):
        try:
            parse_client_hello(raw[:n])
        except TlsError:
            pass
    for i in range(len(raw)):
        for v in (0x00, 0x01, 0x7F, 0xFF):
            b = bytearray(raw)
            b[i] = v
            try:
                parse_client_hello(bytes(b))
            except TlsError:
                pass


def _real_hello_bytes():
    with PcapReader(DATA / "lo_openssl.pcap") as reader:
        for frame in reader:
            s = summarize(frame)
            if s.proto == 6 and s.payload_off:
                d = frame.data[s.payload_off:s.payload_off + s.payload_len]
                if looks_like_client_hello(d):
                    yield d


def test_groups_helper_and_versions_ext_are_used() -> None:
    raw = client_hello(extra=groups_ext(0x6399, 0x001D) + versions_ext(0x0304))
    assert parse_client_hello(raw).sni == "example.com"
