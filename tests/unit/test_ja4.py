"""JA4(analysis/ja4.py): 仕様の例・GREASE の不変・端の値・別実装(生のバイトから読む)との突き合わせ・実際の openssl の録画。"""

from __future__ import annotations

import struct
from hashlib import sha256
from pathlib import Path

import pytest

from netsentinel.analysis import TlsEventSource, summarize
from netsentinel.analysis.ja4 import is_grease, ja4
from netsentinel.analysis.tls import looks_like_client_hello, parse_client_hello
from netsentinel.core.models.tls_event import ClientHello
from netsentinel.pcap.reader import PcapReader
from tests.unit.tls_builders import GREASE, alpn_ext, client_hello, ext, groups_ext, sigalgs_ext, sni_ext, versions_ext

DATA = Path(__file__).parent / "data"


def hx(s: str) -> tuple[int, ...]:
    return tuple(int(x, 16) for x in s.split(",") if x)


# FoxIO JA4.md の例
SPEC_CIPHERS = hx("1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035")
SPEC_EXTS = hx("001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015")
SPEC_SIGS = hx("0403,0804,0401,0503,0805,0501,0806,0601")


def hello(*, ciphers=SPEC_CIPHERS, exts=SPEC_EXTS, sigs=SPEC_SIGS, versions=(0x0304, 0x0303), version=0x0303, alpn=b"h2") -> ClientHello:
    return ClientHello(0x0301, version, 0, tuple(ciphers), tuple(exts), "x.test", (alpn.decode("latin-1"),) if alpn else (), tuple(versions),
                       (), tuple(sigs), False, 0, (), alpn)


def test_spec_example() -> None:
    assert ja4(hello()) == "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_spec_example_without_signature_algorithms() -> None:
    assert ja4(hello(sigs=())).endswith("_6d807ffa2a79")


def test_order_of_ciphers_and_extensions_does_not_matter_but_sigalgs_order_does() -> None:
    base = ja4(hello())
    assert ja4(hello(ciphers=SPEC_CIPHERS[::-1], exts=SPEC_EXTS[::-1])) == base
    assert ja4(hello(sigs=SPEC_SIGS[::-1])) != base


def test_grease_is_ignored_everywhere() -> None:
    base = ja4(hello())
    g = (0x0A0A, 0x1A1A, 0xFAFA)
    assert ja4(hello(ciphers=(g[0], *SPEC_CIPHERS, g[2]), exts=(g[1], *SPEC_EXTS, g[0]), versions=(g[0], 0x0304, 0x0303), sigs=(g[1], *SPEC_SIGS))) == base
    assert [is_grease(v) for v in (0x0A0A, 0xFAFA, 0x0A1A, 0x1301, 0x0000, 0xABAB)] == [True, True, False, False, False, False]
    assert is_grease(0xAAAA) and is_grease(0x2A2A)


@pytest.mark.parametrize(("alpn", "expect"), [
    (b"", "00"), (b"h2", "h2"), (b"http/1.1", "h1"), (b"a", "aa"), (b"\xab", "ab"), (b" ", "20"), (b"\xab\xcd", "ad"),
    (b"\x20\x61", "21"), (b"\x61\x20", "60"), (b"\x30\xab\xcd\x31", "01"), (b"h3", "h3"), (b"acme-tls/1", "a1"),
])
def test_alpn_characters_from_the_spec(alpn: bytes, expect: str) -> None:
    assert ja4(hello(alpn=alpn)).split("_")[0][-2:] == expect


@pytest.mark.parametrize(("versions", "version", "expect"), [
    ((0x0304, 0x0303), 0x0303, "13"), ((0x0303,), 0x0303, "12"), ((), 0x0303, "12"), ((), 0x0301, "10"), ((), 0x0300, "s3"),
    ((), 0x0302, "11"), ((), 0xFEFD, "d2"), ((), 0x0002, "s2"), ((), 0x1234, "00"), ((0x0A0A, 0x0304), 0x0303, "13"),
    ((0x0303, 0x0304, 0x0302), 0x0303, "13"),  # 最大(並びではない)
])
def test_version_field(versions, version, expect) -> None:
    assert ja4(hello(versions=versions, version=version)).split("_")[0][1:3] == expect


def test_sni_flag_counts_and_caps() -> None:
    a = ja4(hello()).split("_")[0]
    assert a[3] == "d" and a[4:6] == "15" and a[6:8] == "16"
    no_sni = ja4(hello(exts=tuple(e for e in SPEC_EXTS if e != 0))).split("_")[0]
    assert no_sni[3] == "i" and no_sni[6:8] == "15"
    many = ja4(hello(ciphers=tuple(range(1, 130)), exts=tuple(range(1, 130)))).split("_")[0]
    assert many[4:6] == "99" and many[6:8] == "99"
    scsv = ja4(hello(ciphers=(0x00FF, 0x5600, 0xFE01))).split("_")[0]
    assert scsv[4:6] == "03"  # SCSV と 0xfe00〜0xfeff も数える


def test_empty_lists_hash_to_zeros() -> None:
    j = ja4(hello(ciphers=(), exts=(), sigs=()))
    assert j.endswith("_000000000000_000000000000")
    assert ja4(hello(exts=(0, 16))).endswith("_000000000000")  # SNI と ALPN だけなら、空と同じ


def test_sni_and_alpn_do_not_enter_extension_hash() -> None:
    a = ja4(hello(exts=(0, 16, 0x000D, 0x002B)))
    b = ja4(hello(exts=(0x000D, 0x002B)))
    assert a.split("_")[2] == b.split("_")[2] and a.split("_")[0] != b.split("_")[0]  # 個数(a 部)は違う


# ---------------------------------------------------------------- 別実装: 生のバイトから、仕様の文章どおりに素直に作る
def ja4_from_raw(rec: bytes) -> str:
    """パーサを使わず、ClientHello のバイト列だけから JA4 を作る(試験用の別実装)。"""
    hs = rec[5:]
    p = 4 + 2 + 32
    p += 1 + hs[p]
    cl = struct.unpack_from(">H", hs, p)[0]
    ciphers = [struct.unpack_from(">H", hs, p + 2 + i)[0] for i in range(0, cl, 2)]
    p += 2 + cl
    p += 1 + hs[p]
    el = struct.unpack_from(">H", hs, p)[0]
    p += 2
    end = p + el
    exts, data = [], {}
    while p < end:
        t, ln = struct.unpack_from(">HH", hs, p)
        exts.append(t)
        data[t] = hs[p + 4:p + 4 + ln]
        p += 4 + ln

    def g(v: int) -> bool:
        return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF

    cs = [c for c in ciphers if not g(c)]
    es = [e for e in exts if not g(e)]
    ver = "12"
    if 43 in data:
        d = data[43]
        vs = [struct.unpack_from(">H", d, 1 + i)[0] for i in range(0, d[0], 2)]
        vs = [v for v in vs if not g(v)]
        ver = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}[max(vs)]
    alpn = "00"
    if 16 in data and len(data[16]) > 3:
        first = data[16][3:3 + data[16][2]]
        alpn = chr(first[0]) + chr(first[-1])
    a = f"t{ver}{'d' if 0 in exts else 'i'}{len(cs):02d}{len(es):02d}{alpn}"
    b = sha256(",".join(f"{c:04x}" for c in sorted(cs)).encode()).hexdigest()[:12]
    rest = ",".join(f"{e:04x}" for e in sorted(es) if e not in (0, 16))
    if 13 in data:
        d = data[13]
        sg = [struct.unpack_from(">H", d, 2 + i)[0] for i in range(0, struct.unpack_from(">H", d)[0], 2)]
        rest += "_" + ",".join(f"{x:04x}" for x in sg if not g(x))  # 仕様の「GREASE はどこでも無視」の読み方(署名方式にも適用)
    return f"{a}_{b}_{sha256(rest.encode()).hexdigest()[:12]}"


def test_independent_implementation_agrees_on_built_hellos() -> None:
    cases = [client_hello(), client_hello(sni=None, alpn=()), client_hello(alpn=("http/1.1",), versions=(0x0304,)),
             client_hello(ciphers=(GREASE, 0x1301, 0xC02F, 0xFAFA), extra=ext(0x3A3A, b"")), client_hello(padding=200, ech=True),
             client_hello(sigs=(0x0403, 0x0804, 0x0A0A, 0x0501), groups=(0x6399, 0x001D))]
    for raw in cases:
        assert ja4(parse_client_hello(raw)) == ja4_from_raw(raw)


def test_known_value_for_a_built_hello_is_pinned() -> None:
    """将来の変更で値が変わらないように固定(別実装と一致することは上で確認済み)。"""
    raw = client_hello()
    assert ja4(parse_client_hello(raw)) == "t13d0305h2_" + sha256(b"1301,1302,c02f").hexdigest()[:12] + "_" + \
        sha256(b"000a,000d,002b_0403,0804").hexdigest()[:12]


def _real_records():
    with PcapReader(DATA / "lo_openssl.pcap") as reader:
        for frame in reader:
            s = summarize(frame)
            if s.proto == 6 and s.payload_off:
                d = frame.data[s.payload_off:s.payload_off + s.payload_len]
                if looks_like_client_hello(d):
                    yield d


def test_real_openssl_recording_agrees_with_independent_implementation() -> None:
    recs = list(_real_records())
    assert len(recs) == 6
    values = [ja4(parse_client_hello(r)) for r in recs]
    assert values == [ja4_from_raw(r) for r in recs]
    assert len(set(values)) >= 3  # 版・ALPN・拡張が違えば値が違う
    # 同じ OpenSSL・同じオプションなら、SNI が違っても JA4 は同じ(SNI は a 部の d/i だけに効く)
    assert values[0].split("_")[1:] == values[3].split("_")[1:] or values[0].split("_")[1] == values[3].split("_")[1]
    assert values[0][:4] == "t13d" and values[3][:4] == "t13i"  # SNI 無しは i
    assert values[1].startswith("t12d")  # -tls1_2


def test_event_source_attaches_ja4_once() -> None:
    from tests.unit.tls_builders import tcp

    raw = client_hello()
    f = tcp(raw)
    src = TlsEventSource()
    ev = src.events([f], [summarize(f)])
    assert ev[0].ja4 == ja4(parse_client_hello(raw))
    bad = tcp(b"\x16\x03\x01\x3f\xff\x01\x00\xff\xff" + b"\x00" * 40)
    ev2 = TlsEventSource().events([bad], [summarize(bad)])
    assert ev2[0].ja4 == ""


def test_ja4_never_raises_on_parsed_garbage() -> None:
    import random

    rnd = random.Random(3)
    seeds = [client_hello(), client_hello(sni=None, alpn=(), versions=())]
    ok = 0
    for _ in range(3000):
        d = bytearray(rnd.choice(seeds))
        for _ in range(rnd.randrange(1, 5)):
            d[rnd.randrange(len(d))] = rnd.getrandbits(8)
        try:
            h = parse_client_hello(bytes(d))
        except Exception:
            continue
        j = ja4(h)
        assert len(j.split("_")) == 3 and len(j.split("_")[1]) == 12 and len(j.split("_")[2]) == 12
        ok += 1
    assert ok > 500
    assert sigalgs_ext and groups_ext and versions_ext and alpn_ext and sni_ext  # ビルダーの読み込み確認


# ---------------------------------------------------------------- 公開 pcap(FoxIO のリポジトリ)との照合。pcap は同梱しない(環境変数でディレクトリを指定したときだけ走る)
def test_public_foxio_traces_match_published_values() -> None:
    """NETSENTINEL_FOXIO_DIR に `git clone https://github.com/FoxIO-LLC/ja4` の場所を指定すると走る。
    sigalg-grease.pcapng(署名方式に GREASE、ClientHello は 2 セグメントに分割)の期待値は、リポジトリの
    zeek/testing/Baseline/tests.ja4-tls-grease/output にある公式の値。"""
    import os

    root = os.environ.get("NETSENTINEL_FOXIO_DIR")
    if not root or not Path(root).is_dir():
        pytest.skip("NETSENTINEL_FOXIO_DIR が未設定")
    base = Path(root)
    expected = (base / "zeek/testing/Baseline/tests.ja4-tls-grease/output").read_text().split()[-1]

    def run(name: str):
        frames, sums = [], []
        with PcapReader(base / "zeek/testing/traces" / name) as reader:
            for f in reader:
                frames.append(f)
                sums.append(summarize(f))
        src = TlsEventSource()
        return list(src.events(frames, sums)) + list(src.finish()), src.counters

    ev, c = run("sigalg-grease.pcapng")
    assert [e.ja4 for e in ev] == [expected] and c.reassembled == 1
    ev, _ = run("tls-handshake.pcapng")
    assert {e.ja4 for e in ev} >= {"t13d1516h2_8daaf6152771_e5627efa2ab1"}
