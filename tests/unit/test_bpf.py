"""bpf パッケージ(コンパイラ・インタプリタ・命令表現)のテスト。特権・カーネル不要。

構成
  1. 構文エラー
  2. 意味(人間が書いた期待値表 × パケット集)
  3. ランダムな式 × 属性ベースの正解(and/or/not の配線・ジャンプ解決を検証)
  4. 境界: 短いパケット、リンク種別、複雑すぎる式
  5. インタプリタ単体、命令列の検証、逆アセンブル
"""

from __future__ import annotations

import ipaddress
import random
import re
import struct
from collections.abc import Callable

import pytest
from filter_cases import CASES, IP_NAMES
from pktbuilder import BY_NAME, CORPUS, Pkt

from netsentinel.bpf import (
    BpfInsn,
    compile_filter,
    format_program,
    parse_filter,
    program_to_bytes,
    run_filter,
    validate_program,
)
from netsentinel.bpf import program as P
from netsentinel.core.errors import FilterError
from netsentinel.core.models import InterfaceInfo, LinkType, OperState

SNAPLEN = 256


def matching(expr: str, link_type: LinkType = LinkType.ETHERNET) -> set[str]:
    program = compile_filter(expr, link_type=link_type, snaplen=SNAPLEN)
    result = set()
    for pkt in CORPUS:
        data = pkt.frame if link_type is LinkType.ETHERNET else pkt.ip_packet
        if link_type is LinkType.RAW_IP and pkt.family is None:
            continue  # L2 ヘッダなしのインターフェースに、ARP などは流れない
        if run_filter(program, data) > 0:
            result.add(pkt.name)
    return result


# ============ 1. 構文エラー ============


@pytest.mark.parametrize(
    ("expr", "fragment"),
    [
        ("tcp and", "途中で終わっています"),
        ("and tcp", "未知の語"),
        ("not", "途中で終わっています"),
        ("port", "途中で終わっています"),
        ("host", "途中で終わっています"),
        ("(tcp", "')' が必要"),
        ("tcp)", "予期しない語"),
        ("()", "未知の語"),
        ("tcp udp", "予期しない語"),
        ("foo", "未知の語"),
        ("src tcp", "'host' か 'port'"),
        ("port abc", "ポート番号"),
        ("port 65536", "ポート番号"),
        ("port -1", "ポート番号"),
        ("port 8o", "ポート番号"),
        ("port ８０", "ポート番号"),  # 全角数字(isdecimal は真だが ASCII ではない)
        ("host example.com", "名前解決"),
        ("host 1.2.3", "IPアドレス"),
        ("host 1.2.3.4.5", "IPアドレス"),
        ("host fe80::1%eth0", "IPアドレス"),  # スコープ ID は受け付けない
        ("tcp " * 300, "長すぎ"),
        ("tcp or " * 130, "語数"),
        ("(" * 40 + "tcp" + ")" * 40, "入れ子"),
        ("not " * 40 + "tcp", "入れ子"),
    ],
)
def test_syntax_errors(expr: str, fragment: str) -> None:
    with pytest.raises(FilterError, match=re.escape(fragment)):  # match は正規表現なので ')' をエスケープ
        compile_filter(expr)


def test_empty_expression_accepts_everything() -> None:
    assert parse_filter("") is None
    assert parse_filter("   \t\n") is None
    program = compile_filter("  ", snaplen=100)
    assert len(program) == 1
    assert run_filter(program, b"") == 100  # 空のパケットでも通す(何も読まない)


@pytest.mark.parametrize("snaplen", [0, -1, 2**32])
def test_invalid_snaplen(snaplen: int) -> None:
    with pytest.raises(FilterError):
        compile_filter("tcp", snaplen=snaplen)


# ============ 2. 意味 ============


@pytest.mark.parametrize("expr", list(CASES), ids=[repr(e) for e in CASES])
def test_filter_matches_expected_packets(expr: str) -> None:
    assert matching(expr) == CASES[expr]


@pytest.mark.parametrize("expr", [e for e in CASES if "arp" not in e], ids=lambda e: repr(e))
def test_filters_on_raw_ip_link(expr: str) -> None:
    """L2 ヘッダなし(WireGuard など)でも、IP パケットについては同じ結果になる。"""
    assert matching(expr, LinkType.RAW_IP) == CASES[expr] & IP_NAMES


def test_arp_is_rejected_on_raw_ip() -> None:
    with pytest.raises(FilterError, match="Ethernet"):
        compile_filter("arp", link_type=LinkType.RAW_IP)
    with pytest.raises(FilterError, match="Ethernet"):
        compile_filter("tcp or arp", link_type=LinkType.RAW_IP)


def test_unsupported_link_type_is_rejected() -> None:
    with pytest.raises(FilterError):
        compile_filter("tcp", link_type=999)  # type: ignore[arg-type]


def test_matching_packets_return_snaplen_and_others_zero() -> None:
    program = compile_filter("tcp port 443", snaplen=77)
    assert run_filter(program, BY_NAME["tcp4_443"].frame) == 77
    assert run_filter(program, BY_NAME["icmp4"].frame) == 0


def test_precedence_and_binds_tighter_than_or() -> None:
    """tcpdump と違い、and が or より強い。混在させるときは括弧を付ける、という仕様の固定。"""
    assert matching("tcp or udp and port 53") == CASES["tcp or udp and port 53"]
    assert matching("tcp or udp and port 53") != matching("(tcp or udp) and port 53")


# ============ 3. ランダムな式 × 属性ベースの正解 ============
# 正解は「パケットの属性」から Python で直接計算する(BPF もコンパイラの AST も使わない)。

Predicate = Callable[[Pkt], bool]
Tree = tuple  # ("atom", text, predicate) | ("not", t) | ("and", l, r) | ("or", l, r)


def _same_addr(a: str | None, b: str) -> bool:
    return a is not None and ipaddress.ip_address(a) == ipaddress.ip_address(b)


def _atoms() -> list[tuple[str, Predicate]]:
    atoms: list[tuple[str, Predicate]] = [
        ("ip", lambda p: p.family == 4),
        ("ip6", lambda p: p.family == 6),
        ("arp", lambda p: p.arp),
        ("tcp", lambda p: p.l4 == "tcp"),
        ("udp", lambda p: p.l4 == "udp"),
        ("icmp", lambda p: p.l4 == "icmp"),
        ("icmp6", lambda p: p.l4 == "icmp6"),
    ]
    for n in (53, 443, 8080, 9999):
        def has_ports(p: Pkt) -> bool:
            return p.l4 in ("tcp", "udp") and p.first_fragment
        atoms += [
            (f"port {n}", lambda p, n=n: has_ports(p) and n in (p.sport, p.dport)),
            (f"src port {n}", lambda p, n=n: has_ports(p) and p.sport == n),
            (f"dst port {n}", lambda p, n=n: has_ports(p) and p.dport == n),
        ]
    for a in ("10.0.0.1", "10.0.0.2", "8.8.8.8", "10.9.9.9", "2001:db8::1", "2001:db8::2"):
        atoms += [
            (f"host {a}", lambda p, a=a: _same_addr(p.src, a) or _same_addr(p.dst, a)),
            (f"src host {a}", lambda p, a=a: _same_addr(p.src, a)),
            (f"dst host {a}", lambda p, a=a: _same_addr(p.dst, a)),
        ]
    return atoms


ATOMS = _atoms()


def _random_tree(rng: random.Random, depth: int) -> Tree:
    if depth == 0 or rng.random() < 0.25:
        text, pred = rng.choice(ATOMS)
        return ("atom", text, pred)
    kind = rng.choice(["and", "or", "not"])
    if kind == "not":
        return ("not", _random_tree(rng, depth - 1))
    return (kind, _random_tree(rng, depth - 1), _random_tree(rng, depth - 1))


_PREC = {"or": 1, "and": 2, "not": 3, "atom": 4}


def _render(tree: Tree, parent_prec: int = 0) -> str:
    kind = tree[0]
    if kind == "atom":
        return tree[1]
    if kind == "not":
        text = "not " + _render(tree[1], _PREC["not"])
    else:
        text = f"{_render(tree[1], _PREC[kind])} {kind} {_render(tree[2], _PREC[kind])}"
    return f"({text})" if _PREC[kind] < parent_prec else text  # 必要なときだけ括弧を付ける


def _evaluate(tree: Tree, pkt: Pkt) -> bool:
    kind = tree[0]
    if kind == "atom":
        return tree[2](pkt)
    if kind == "not":
        return not _evaluate(tree[1], pkt)
    if kind == "and":
        return _evaluate(tree[1], pkt) and _evaluate(tree[2], pkt)
    return _evaluate(tree[1], pkt) or _evaluate(tree[2], pkt)


@pytest.mark.parametrize("seed", range(8))
def test_random_expressions_match_attribute_oracle(seed: int) -> None:
    rng = random.Random(seed)
    compiled = skipped = 0
    for _ in range(60):
        tree = _random_tree(rng, depth=3)
        text = _render(tree)
        try:
            program = compile_filter(text, snaplen=SNAPLEN)
        except FilterError as exc:
            assert "複雑すぎます" in str(exc), f"想定外のエラー: {text!r}: {exc}"
            skipped += 1
            continue
        compiled += 1
        for pkt in CORPUS:
            expected = _evaluate(tree, pkt)
            actual = run_filter(program, pkt.frame) > 0
            assert actual == expected, f"{text!r} on {pkt.name}: expected {expected}"
    assert compiled > skipped, "ほとんどの式が「複雑すぎる」になっている(テストが空洞化)"


# ============ 4. 境界 ============


@pytest.mark.parametrize("expr", list(CASES), ids=[repr(e) for e in CASES])
def test_truncated_packets_never_crash_and_are_dropped_or_accepted(expr: str) -> None:
    """どんな長さで切れていても例外にならず、結果は 0(破棄)か snaplen のどちらか。"""
    program = compile_filter(expr, snaplen=SNAPLEN)
    for pkt in CORPUS:
        for cut in range(len(pkt.frame) + 1):
            assert run_filter(program, pkt.frame[:cut]) in (0, SNAPLEN)


def test_out_of_bounds_read_drops_the_packet_even_under_not() -> None:
    """範囲外を読んだ時点で破棄になる(カーネル・libpcap と同じ)。not でも「真」にはならない。"""
    frame = BY_NAME["tcp4_443"].frame
    cut = frame[: 14 + 20 + 1]  # IPv4 ヘッダまでは揃っているが、ポートのバイトがない
    assert run_filter(compile_filter("port 22"), cut) == 0
    assert run_filter(compile_filter("not port 22"), cut) == 0
    assert run_filter(compile_filter("not port 22"), frame) > 0  # 完全なパケットなら通る


def test_too_complex_expression_is_rejected_cleanly() -> None:
    expr = " or ".join(f"host 2001:db8::{i:x}" for i in range(1, 41))
    with pytest.raises(FilterError, match="複雑すぎます"):
        compile_filter(expr)


def test_moderately_large_expression_still_compiles() -> None:
    expr = " or ".join(f"host 10.0.0.{i}" for i in range(1, 11))
    program = compile_filter(expr)
    assert run_filter(program, BY_NAME["tcp4_443"].frame) > 0  # 10.0.0.1 / 10.0.0.2
    assert run_filter(program, BY_NAME["udp4_dns_r"].frame) > 0  # 宛先 10.0.0.1
    assert run_filter(program, BY_NAME["tcp6_443"].frame) == 0


@pytest.mark.parametrize("expr", list(CASES), ids=[repr(e) for e in CASES])
def test_every_compiled_program_is_structurally_valid(expr: str) -> None:
    program = compile_filter(expr)
    validate_program(program)
    assert program[-1].code == P.BPF_RET | P.BPF_K
    assert program[-1].k == 0 or len(program) == 1  # 最後は「破棄」(空の式は単一の RET)
    assert all(0 <= i.jt <= 255 and 0 <= i.jf <= 255 for i in program)


# ============ 5. インタプリタ・命令列の検証・逆アセンブル ============

LDW = P.BPF_LD | P.BPF_W | P.BPF_ABS
LDH = P.BPF_LD | P.BPF_H | P.BPF_ABS
LDB = P.BPF_LD | P.BPF_B | P.BPF_ABS
RET_A = P.BPF_RET | P.BPF_A
RET_K = P.BPF_RET | P.BPF_K


def run(insns: list[BpfInsn], packet: bytes = b"\x01\x02\x03\x04") -> int:
    return run_filter(tuple(insns), packet)


def test_vm_loads_are_big_endian() -> None:
    assert run([BpfInsn(LDB, k=1), BpfInsn(RET_A)]) == 0x02
    assert run([BpfInsn(LDH, k=1), BpfInsn(RET_A)]) == 0x0203
    assert run([BpfInsn(LDW, k=0), BpfInsn(RET_A)]) == 0x01020304


def test_vm_out_of_bounds_returns_zero() -> None:
    assert run([BpfInsn(LDW, k=2), BpfInsn(RET_K, k=99)]) == 0
    assert run([BpfInsn(LDB, k=4), BpfInsn(RET_K, k=99)]) == 0
    assert run([BpfInsn(LDB, k=3), BpfInsn(RET_K, k=99)]) == 99


def test_vm_indirect_and_msh_and_tax_txa_len() -> None:
    ldx_imm = P.BPF_LDX | P.BPF_IMM
    ld_ind_b = P.BPF_LD | P.BPF_B | P.BPF_IND
    assert run([BpfInsn(ldx_imm, k=1), BpfInsn(ld_ind_b, k=1), BpfInsn(RET_A)]) == 0x03
    ldx_msh = P.BPF_LDX | P.BPF_B | P.BPF_MSH
    txa = P.BPF_MISC | P.BPF_TXA
    assert run([BpfInsn(ldx_msh, k=0), BpfInsn(txa), BpfInsn(RET_A)], b"\x45") == 20  # IHL=5 → 20 バイト
    assert run([BpfInsn(ldx_msh, k=0), BpfInsn(txa), BpfInsn(RET_A)], b"\x4f") == 60  # IHL=15 → 60 バイト
    assert run([BpfInsn(P.BPF_LD | P.BPF_W | P.BPF_LEN), BpfInsn(RET_A)], b"abcdef") == 6
    tax = P.BPF_MISC | P.BPF_TAX
    assert run([BpfInsn(P.BPF_LD | P.BPF_IMM, k=7), BpfInsn(tax),
                BpfInsn(P.BPF_LD | P.BPF_IMM, k=0), BpfInsn(txa), BpfInsn(RET_A)]) == 7


@pytest.mark.parametrize(
    ("op", "a", "operand", "expected"),
    [
        (P.BPF_ADD, 5, 3, 8), (P.BPF_ADD, 0xFFFFFFFF, 1, 0),  # 32bit で折り返す
        (P.BPF_SUB, 5, 3, 2), (P.BPF_SUB, 0, 1, 0xFFFFFFFF),
        (P.BPF_MUL, 6, 7, 42), (P.BPF_DIV, 20, 3, 6), (P.BPF_MOD, 20, 3, 2),
        (P.BPF_AND, 0b1100, 0b1010, 0b1000), (P.BPF_OR, 0b1100, 0b1010, 0b1110),
        (P.BPF_XOR, 0b1100, 0b1010, 0b0110), (P.BPF_LSH, 1, 4, 16), (P.BPF_RSH, 256, 4, 16),
        (P.BPF_LSH, 1, 32, 0), (P.BPF_RSH, 1, 32, 0),
    ],
)
def test_vm_alu(op: int, a: int, operand: int, expected: int) -> None:
    program = [BpfInsn(P.BPF_LD | P.BPF_IMM, k=a), BpfInsn(P.BPF_ALU | op | P.BPF_K, k=operand),
               BpfInsn(RET_A)]
    assert run(program) == expected


def test_vm_neg_and_division_by_zero() -> None:
    neg = [BpfInsn(P.BPF_LD | P.BPF_IMM, k=1), BpfInsn(P.BPF_ALU | P.BPF_NEG), BpfInsn(RET_A)]
    assert run(neg) == 0xFFFFFFFF
    for op in (P.BPF_DIV, P.BPF_MOD):
        div0 = [BpfInsn(P.BPF_LD | P.BPF_IMM, k=5), BpfInsn(P.BPF_ALU | op | P.BPF_K, k=0), BpfInsn(RET_K, k=1)]
        assert run(div0) == 0


@pytest.mark.parametrize(
    ("op", "a", "operand", "taken"),
    [
        (P.BPF_JEQ, 5, 5, True), (P.BPF_JEQ, 5, 6, False),
        (P.BPF_JGT, 6, 5, True), (P.BPF_JGT, 5, 5, False),
        (P.BPF_JGE, 5, 5, True), (P.BPF_JGE, 4, 5, False),
        (P.BPF_JSET, 0b0101, 0b0100, True), (P.BPF_JSET, 0b0101, 0b1010, False),
    ],
)
def test_vm_conditional_jumps(op: int, a: int, operand: int, taken: bool) -> None:
    program = [BpfInsn(P.BPF_LD | P.BPF_IMM, k=a), BpfInsn(P.BPF_JMP | op | P.BPF_K, jt=0, jf=1, k=operand),
               BpfInsn(RET_K, k=1), BpfInsn(RET_K, k=2)]
    assert run(program) == (1 if taken else 2)


def test_vm_unconditional_jump() -> None:
    program = [BpfInsn(P.BPF_JMP | P.BPF_JA, k=1), BpfInsn(RET_K, k=1), BpfInsn(RET_K, k=2)]
    assert run(program) == 2


def test_vm_rejects_unsupported_instructions() -> None:
    with pytest.raises(ValueError):  # スクラッチメモリ
        run([BpfInsn(P.BPF_LD | P.BPF_MEM, k=0), BpfInsn(RET_K, k=1)])
    with pytest.raises(ValueError):  # 負のオフセット(カーネル拡張)
        run([BpfInsn(LDB, k=0xFFFFF000), BpfInsn(RET_K, k=1)])


@pytest.mark.parametrize(
    "program",
    [
        (),  # 空
        (BpfInsn(LDB, k=0),),  # RET で終わらない
        (BpfInsn(P.BPF_JMP | P.BPF_JEQ | P.BPF_K, jt=5, jf=0), BpfInsn(RET_K)),  # ジャンプ先が範囲外
        (BpfInsn(P.BPF_JMP | P.BPF_JA, k=9), BpfInsn(RET_K)),
        (BpfInsn(RET_K, k=2**32),),  # k が範囲外
        (BpfInsn(RET_K, jt=256),),  # jt が範囲外
        (BpfInsn(RET_K),) * (P.MAX_INSNS + 1),  # 長すぎ
    ],
    ids=["empty", "no-ret", "jump-oob", "ja-oob", "k-range", "jt-range", "too-long"],
)
def test_validate_program_rejects_invalid(program: tuple[BpfInsn, ...]) -> None:
    with pytest.raises(FilterError):
        validate_program(program)


def test_program_to_bytes_layout() -> None:
    data = program_to_bytes((BpfInsn(0x0028, 1, 2, 12), BpfInsn(RET_K, 0, 0, 0x100)))
    assert len(data) == 16
    assert struct.unpack("=HBBI", data[:8]) == (0x28, 1, 2, 12)
    assert struct.unpack("=HBBI", data[8:]) == (RET_K, 0, 0, 0x100)


def test_format_program_is_tcpdump_like() -> None:
    text = format_program(compile_filter("udp", snaplen=256))
    lines = text.splitlines()
    assert lines[0] == "(000) ldh      [12]"
    assert lines[1].startswith("(001) jeq      #0x800")
    assert lines[-2] == "(%03d) ret      #256" % (len(lines) - 2)
    assert lines[-1] == "(%03d) ret      #0" % (len(lines) - 1)
    assert "ldxb     4*([14]&0xf)" in format_program(compile_filter("port 80"))


# ============ 6. エンジンへの統合(特権不要の部分) ============


def _fake_info(link_type: LinkType) -> InterfaceInfo:
    return InterfaceInfo(name="fake0", index=9, admin_up=True, operstate=OperState.UP, mtu=1500,
                         mac=None, is_loopback=False, is_virtual=False, link_type=link_type)


def test_engine_rejects_bad_filter_at_construction() -> None:
    from netsentinel.capture.engines import AfPacketEngine

    with pytest.raises(FilterError):
        AfPacketEngine("lo", bpf_filter="tcp port abc")


def test_engine_rejects_filter_incompatible_with_link_type_before_creating_a_socket() -> None:
    """arp は RAW_IP では使えない。ソケット(=特権が要る処理)を作る前に FilterError になること。"""
    from netsentinel.capture.engines import AfPacketEngine

    engine = AfPacketEngine("fake0", bpf_filter="arp", lookup=lambda _n: _fake_info(LinkType.RAW_IP))
    with pytest.raises(FilterError, match="Ethernet"):
        engine.open()
    assert engine.bpf_program is None
