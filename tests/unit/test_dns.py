"""DNS パーサのテスト: 正常系の golden、圧縮ポインタ、攻撃的な入力、ファジング、最悪ケースの時間。"""

from __future__ import annotations

import random
import time

import pytest
from dns_builders import (a_rdata, aaaa_rdata, header, name, opt_record, pointer, question, raw_labels, record,
                          simple_query, txt_rdata)

from netsentinel.analysis.dns import (MAX_ITEMS_PER_MESSAGE, MAX_POINTER_JUMPS, parse_dns, read_name)
from netsentinel.core.errors import DnsError

# ============ 正常系 ============


def test_simple_query() -> None:
    msg = parse_dns(simple_query("www.Example.com", 28, ident=0xBEEF))
    assert msg.id == 0xBEEF and not msg.is_response and msg.recursion_desired and msg.opcode == 0
    assert len(msg.questions) == 1 and msg.complete and msg.issues == ()
    q = msg.questions[0]
    assert (q.name, q.qtype, q.qclass, q.type_name) == ("www.Example.com", 28, 1, "AAAA")  # 大文字小文字は保持
    assert msg.answers == () and msg.edns_udp_size is None and msg.rcode_name == "NOERROR"


def test_response_with_a_and_aaaa_and_cname() -> None:
    qn = name("www.example.com")
    data = (header(7, qr=1, ra=1, aa=1, qd=1, an=3)
            + question(qn, 1)
            + record(pointer(12), 5, name("web.example.com"), ttl=60)
            + record(name("web.example.com"), 1, a_rdata("192.0.2.1"))
            + record(name("web.example.com"), 28, aaaa_rdata([0x2001, 0xDB8, 0, 0, 0, 0, 0, 1])))
    msg = parse_dns(data)
    assert msg.is_response and msg.authoritative and msg.recursion_available and msg.complete and not msg.issues
    cname, a, aaaa = msg.answers
    assert (cname.name, cname.type_name, cname.value, cname.ttl) == ("www.example.com", "CNAME", "web.example.com", 60)
    assert (a.type_name, a.value) == ("A", "192.0.2.1")
    assert (aaaa.type_name, aaaa.value) == ("AAAA", "2001:db8::1")


def test_mx_txt_soa_srv_ns_ptr() -> None:
    soa_rdata = (name("ns1.example.com") + name("hostmaster.example.com")
                 + (2024010101).to_bytes(4, "big") + (7200).to_bytes(4, "big") + (3600).to_bytes(4, "big")
                 + (1209600).to_bytes(4, "big") + (300).to_bytes(4, "big"))
    srv_rdata = (10).to_bytes(2, "big") + (20).to_bytes(2, "big") + (5060).to_bytes(2, "big") + name("sip.example.com")
    data = (header(1, qr=1, qd=1, an=6)
            + question(name("example.com"), 255)
            + record(name("example.com"), 15, (5).to_bytes(2, "big") + name("mail.example.com"))
            + record(name("example.com"), 16, txt_rdata(b"v=spf1 -all", b'say "hi"\\'))
            + record(name("example.com"), 6, soa_rdata)
            + record(name("_sip._udp.example.com"), 33, srv_rdata)
            + record(name("example.com"), 2, name("ns1.example.com"))
            + record(name("1.2.0.192.in-addr.arpa"), 12, name("host.example.com")))
    msg = parse_dns(data)
    assert msg.complete and not msg.issues
    mx, txt, soa, srv, ns, ptr = msg.answers
    assert mx.value == ("5", "mail.example.com")
    assert txt.value == ("v=spf1 -all", 'say \\"hi\\"\\\\')
    assert soa.value == ("ns1.example.com", "hostmaster.example.com", "2024010101", "7200", "3600", "1209600", "300")
    assert srv.value == ("10", "20", "5060", "sip.example.com")
    assert ns.value == "ns1.example.com" and ptr.value == "host.example.com"
    assert msg.questions[0].type_name == "ANY"


def test_unknown_type_keeps_raw_rdata() -> None:
    msg = parse_dns(header(1, qr=1, an=1) + record(name("a.b"), 999, b"\x01\x02\x03"))
    rec = msg.answers[0]
    assert rec.type_name == "TYPE999" and rec.rdata == b"\x01\x02\x03" and rec.value is None


def test_bad_rdata_length_for_known_type_gives_no_value() -> None:
    data = header(1, qr=1, an=2) + record(name("a.b"), 1, b"\x01\x02\x03") + record(name("a.b"), 28, b"\x00" * 15)
    msg = parse_dns(data)
    assert msg.complete and all(r.value is None for r in msg.answers)


def test_nxdomain_flags_and_opcode() -> None:
    msg = parse_dns(header(9, qr=1, rcode=3, ra=1, ad=1, cd=1, tc=1, opcode=4, qd=1) + question(name("nope.example")))
    assert msg.rcode == 3 and msg.rcode_name == "NXDOMAIN" and msg.opcode_name == "NOTIFY"
    assert msg.authentic_data and msg.checking_disabled and msg.truncated


def test_edns_opt_record() -> None:
    data = header(1, qr=1, qd=1, ar=1, rcode=3) + question(name("a.b")) + opt_record(1232, ext_rcode=1, do=True)
    msg = parse_dns(data)
    assert msg.edns_udp_size == 1232 and msg.dnssec_ok
    assert msg.rcode == (1 << 4) | 3 and msg.rcode_name == "RCODE19"
    assert msg.additional[0].type_name == "OPT"
    plain = parse_dns(header(1, qd=1, ar=1) + question(name("a.b")) + opt_record(512))
    assert plain.edns_udp_size == 512 and not plain.dnssec_ok and plain.rcode == 0


def test_root_name_and_empty_sections() -> None:
    msg = parse_dns(header(1, qd=1) + question(b"\x00", 2))
    assert msg.questions[0].name == "."
    assert parse_dns(header(5)).questions == () and parse_dns(header(5)).complete


# ============ 名前の表現 ============


def test_label_escaping() -> None:
    data = header(1, qd=1) + question(raw_labels(b"a.b", b"c\\d", b"sp ace", b"\x00\x7f\xff", b"ok"))
    got = parse_dns(data).questions[0].name
    assert got == "a\\.b.c\\\\d.sp\\032ace.\\000\\127\\255.ok"
    assert all(0x20 < ord(c) < 0x7F for c in got)  # 出力は印字可能な ASCII だけ(ログ・UI に制御文字を持ち込まない)


def test_case_is_preserved() -> None:
    assert parse_dns(simple_query("WwW.eXaMpLe.CoM")).questions[0].name == "WwW.eXaMpLe.CoM"


def test_longest_legal_name_and_label() -> None:
    label63 = b"a" * 63
    parse = parse_dns(header(1, qd=1) + question(raw_labels(label63)))
    assert parse.questions[0].name == "a" * 63 and not parse.issues
    # 255 バイトちょうど: 63+1 を 3 つ(192) + 61+1 = 254、最後のゼロで 255
    wire = raw_labels(b"a" * 63, b"b" * 63, b"c" * 63, b"d" * 61)
    assert len(wire) == 255
    assert parse_dns(header(1, qd=1) + question(wire)).questions[0].name.count(".") == 3


def test_name_longer_than_255_is_rejected() -> None:
    wire = raw_labels(b"a" * 63, b"b" * 63, b"c" * 63, b"d" * 62)  # 256 バイト
    assert len(wire) == 256
    msg = parse_dns(header(1, qd=1) + question(wire))
    assert msg.questions == () and not msg.complete and any("255" in i for i in msg.issues)


def test_label_type_bits_reserved() -> None:
    for first in (0x40, 0x80, 0x41, 0xBF):
        msg = parse_dns(header(1, qd=1) + bytes([first]) + b"abc\x00\x00\x01\x00\x01")
        assert msg.questions == () and any("予約" in i for i in msg.issues), hex(first)


# ============ 圧縮ポインタ ============


def test_pointer_to_earlier_name_and_suffix_sharing() -> None:
    # 2 つ目の名前は「mail」ラベル + example.com へのポインタ
    base = header(1, qr=1, qd=1, an=1) + question(name("example.com"))
    rec = record(b"\x04mail" + pointer(12), 1, a_rdata("10.0.0.1"))
    msg = parse_dns(base + rec)
    assert msg.answers[0].name == "mail.example.com" and msg.complete


def test_pointer_chain_resolves_and_returns_position_after_first_pointer() -> None:
    data = bytearray(b"\x00" * 12)
    data += name("a.example.com")  # offset 12
    second = len(data)
    data += b"\x01b" + pointer(12)  # 'b' + → a.example.com
    third = len(data)
    data += pointer(second)  # → second
    value, end = read_name(bytes(data), third)
    assert value == "b.a.example.com" and end == third + 2


def test_forward_and_self_pointers_are_rejected() -> None:
    # 自分自身
    data = header(1, qd=1) + pointer(12) + b"\x00\x01\x00\x01"
    msg = parse_dns(data)
    assert msg.questions == () and any("前方" in i or "自分自身" in i for i in msg.issues)
    # 前方
    data = header(1, qd=1) + pointer(30) + b"\x00\x01\x00\x01" + b"\x00" * 30
    assert parse_dns(data).questions == ()


def test_pointer_loops_cannot_hang() -> None:
    # a → b → a のループ: b が a より後ろにあるので「前方」として拒否される
    buf = bytearray(b"\x00" * 12)
    a = len(buf)
    buf += b"\x01x" + pointer(a + 4)  # a: 'x' + → b
    b = len(buf)
    buf += b"\x01y" + pointer(a)  # b: 'y' + → a
    start = time.perf_counter()
    with pytest.raises(Exception) as info:
        read_name(bytes(buf), a)
    assert type(info.value).__name__ == "_Malformed"
    assert time.perf_counter() - start < 0.1
    assert b > a


def test_backward_pointer_chain_longer_than_limit_is_rejected() -> None:
    # 各ポインタが 1 つ前のポインタを指す連鎖(後ろ向きなのでループではないが、長さに上限がある)
    n = MAX_POINTER_JUMPS + 5
    buf = bytearray(b"\x00" * 12)
    buf += b"\x00"  # offset 12: ルート
    first = 12
    for _ in range(n):
        buf += pointer(first)
        first = len(buf) - 2
    with pytest.raises(Exception) as info:
        read_name(bytes(buf), first)
    assert type(info.value).__name__ == "_Malformed" and "長すぎ" in str(info.value)
    # 上限ぎりぎりなら読める
    buf2 = bytearray(b"\x00" * 12) + b"\x00"
    first = 12
    for _ in range(MAX_POINTER_JUMPS):
        buf2 += pointer(first)
        first = len(buf2) - 2
    assert read_name(bytes(buf2), first)[0] == "."


def test_pointer_cutting_a_name_midway_and_pointer_past_end() -> None:
    msg = parse_dns(header(1, qd=1) + b"\xc0")  # ポインタの 1 バイト目だけ(残りが質問の最小長に満たない)
    assert msg.questions == () and not msg.complete and msg.issues
    with pytest.raises(Exception) as info:
        read_name(header(1, qd=1) + b"\xc0", 12)  # 名前の読み取り自体は「途中で切れている」と言う
    assert type(info.value).__name__ == "_Malformed" and "途中で切れて" in str(info.value)
    msg = parse_dns(header(1, qd=1) + b"\x03abc\xc0")  # 最小長は満たすが、ポインタの 2 バイト目が無い
    assert msg.questions == () and any("途中で切れて" in i for i in msg.issues)
    msg = parse_dns(header(1, qd=1) + pointer(0x3FFF) + b"\x00\x01\x00\x01")
    assert msg.questions == ()


def test_pointer_into_header_is_allowed_but_harmless() -> None:
    # ヘッダ内(offset 0..11)を指すのは仕様上は変だが、後ろ向きなので必ず終わる。落ちないことだけを確かめる。
    for target in range(12):
        parse_dns(header(1, qd=1) + pointer(target) + b"\x00\x01\x00\x01")


# ============ 壊れた・嘘の入力 ============


def test_short_input_raises_dns_error_only_below_12() -> None:
    for n in range(12):
        with pytest.raises(DnsError):
            parse_dns(b"\x00" * n)
    parse_dns(b"\x00" * 12)


def test_lying_counts_are_capped_by_remaining_bytes() -> None:
    data = header(1, qd=65535, an=65535, ns=65535, ar=65535) + question(name("a.b"))
    start = time.perf_counter()
    msg = parse_dns(data)
    assert time.perf_counter() - start < 0.1
    assert not msg.complete and len(msg.questions) <= 1 and any("収まりません" in i for i in msg.issues)


def test_count_larger_than_present_keeps_what_was_read() -> None:
    data = header(1, qr=1, qd=1, an=3) + question(name("a.b")) + record(name("a.b"), 1, a_rdata("1.2.3.4"))
    msg = parse_dns(data)
    assert len(msg.answers) == 1 and not msg.complete and msg.issues


def test_truncated_at_every_length_never_raises() -> None:
    full = (header(1, qr=1, qd=1, an=2, ar=1) + question(name("www.example.com"))
            + record(pointer(12), 5, name("web.example.com")) + record(name("web.example.com"), 1, a_rdata("1.2.3.4"))
            + opt_record(1232))
    for n in range(12, len(full) + 1):
        msg = parse_dns(full[:n])
        if n < len(full):
            assert not msg.complete or msg.issues, n  # 途中で切れたものは「完全」と言わない
        else:
            assert msg.complete and not msg.issues
    # 12 バイト未満は DnsError
    with pytest.raises(DnsError):
        parse_dns(full[:11])


def test_rdlength_beyond_message_is_malformed_not_exception() -> None:
    data = header(1, qr=1, an=1) + name("a.b") + (1).to_bytes(2, "big") + (1).to_bytes(2, "big") + (0).to_bytes(4, "big") \
        + (200).to_bytes(2, "big") + b"\x01\x02"
    msg = parse_dns(data)
    assert msg.answers == () and any("RDATA" in i for i in msg.issues)


def test_name_in_rdata_cannot_extend_beyond_rdlength() -> None:
    # CNAME の RDATA が 2 バイトしか無いのに、名前が 5 バイト続く
    data = header(1, qr=1, an=1) + record(name("a.b"), 5, b"\x03ab")[:-2] + b""  # 先に壊れた形を作る
    rec = name("a.b") + (5).to_bytes(2, "big") + (1).to_bytes(2, "big") + (0).to_bytes(4, "big") + (2).to_bytes(2, "big") \
        + b"\x03a" + b"bc\x00"
    msg = parse_dns(header(1, qr=1, an=1) + rec)
    assert msg.answers and msg.answers[0].value is None  # 値は取れないが、生の rdata は残る
    assert data  # (組み立てが例外にならないことの確認)


def test_trailing_bytes_are_noted() -> None:
    msg = parse_dns(simple_query() + b"\xde\xad")
    assert msg.complete and any("余り" in i for i in msg.issues)


def test_item_cap() -> None:
    n = MAX_ITEMS_PER_MESSAGE + 50
    data = header(1, qr=1, qd=1, an=n) + question(name("a.b")) + b"".join(record(b"\x00", 1, a_rdata("1.2.3.4")) for _ in range(n))
    msg = parse_dns(data)
    assert len(msg.questions) + len(msg.answers) == MAX_ITEMS_PER_MESSAGE
    assert not msg.complete and any(str(MAX_ITEMS_PER_MESSAGE) in i for i in msg.issues)


def test_max_bytes_limit() -> None:
    data = simple_query() + b"\x00" * 100
    assert parse_dns(data, max_bytes=len(simple_query())).issues == ()


# ============ ファジング ============


def _corpus() -> list[bytes]:
    qn = name("www.example.com")
    return [
        simple_query(),
        header(1, qr=1, qd=1, an=2, ar=1) + question(qn) + record(pointer(12), 5, name("web.example.com"))
        + record(name("web.example.com"), 28, aaaa_rdata([1] * 8)) + opt_record(4096, do=True),
        header(1, qr=1, qd=1, an=1, ns=1) + question(qn, 15)
        + record(pointer(12), 15, (10).to_bytes(2, "big") + b"\x04mail" + pointer(16))
        + record(pointer(16), 6, name("ns.example.com") + name("h.example.com") + b"\x00" * 20),
        header(1, qr=1, an=1) + record(name("t.example"), 16, txt_rdata(b"a" * 100, b"b\x00c")),
    ]


def test_fuzz_mutations_never_raise_and_stay_bounded() -> None:
    rng = random.Random(0xD25)
    worst = 0.0
    for base in _corpus():
        for _ in range(3000):
            buf = bytearray(base)
            for _ in range(rng.randint(1, 6)):
                kind = rng.random()
                if kind < 0.6 and buf:
                    buf[rng.randrange(len(buf))] = rng.randrange(256)
                elif kind < 0.8 and buf:
                    del buf[rng.randrange(len(buf)):]
                else:
                    buf.insert(rng.randrange(len(buf) + 1), rng.randrange(256))
            data = bytes(buf)
            start = time.perf_counter()
            try:
                msg = parse_dns(data)
            except DnsError:
                assert len(data) < 12
                continue
            worst = max(worst, time.perf_counter() - start)
            assert all(0x20 < ord(c) < 0x7F or c == " " for q in msg.questions for c in q.name)
            assert len(msg.questions) + len(msg.answers) + len(msg.authority) + len(msg.additional) <= MAX_ITEMS_PER_MESSAGE
            if not msg.complete:
                assert msg.issues
    assert worst < 0.05


def test_fuzz_random_bytes() -> None:
    rng = random.Random(7)
    for _ in range(4000):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 200)))
        try:
            parse_dns(data)
        except DnsError:
            assert len(data) < 12


def test_worst_case_pointer_heavy_message_is_fast() -> None:
    # 最初のレコードの RDATA(TXT)の中に、ルート名 + 後ろ向きポインタの連鎖(31 本)を置く。
    # 以降の 511 件のレコードの名前は、すべてその連鎖の末尾を指す → 1 件あたり最大の 32 ジャンプ。
    base = 12 + 1 + 10  # 先頭レコードの名前(1) + type/class/ttl/rdlength(10) の直後 = RDATA の開始位置
    chain = b"\x00"
    last = base
    for _ in range(MAX_POINTER_JUMPS - 1):
        chain += pointer(last)
        last = base + len(chain) - 2
    buf = bytearray(header(1, qr=1, an=MAX_ITEMS_PER_MESSAGE))
    buf += record(b"\x00", 999, chain)
    assert len(buf) == base + len(chain)
    for _ in range(MAX_ITEMS_PER_MESSAGE - 1):
        buf += record(pointer(last), 1, a_rdata("1.2.3.4"))
    start = time.perf_counter()
    msg = parse_dns(bytes(buf))
    elapsed = time.perf_counter() - start
    assert len(msg.answers) == MAX_ITEMS_PER_MESSAGE and msg.complete and not msg.issues
    assert all(r.name == "." for r in msg.answers)
    assert elapsed < 0.5, elapsed  # 実測は十数 ms(上限の確認であって、性能の主張ではない)
