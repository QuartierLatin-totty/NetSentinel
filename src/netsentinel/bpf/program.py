"""古典 BPF(cBPF)の命令表現・検証・逆アセンブル。

cBPF は「アキュムレータ A と索引レジスタ X だけを持つ、ループのない小さな仮想マシン」。
カーネルがパケットごとに実行し、戻り値が「何バイト通すか」(0 なら破棄)になる。

1命令は 8 バイト: struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; }
  code : 命令の種類(下の定数の OR で組み立てる)
  jt/jf: 条件ジャンプの「真/偽のとき、次の命令から数えて何命令先へ進むか」(前方のみ、各 0〜255)
  k    : 即値、パケット内のオフセット、など
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from netsentinel.core.errors import FilterError

# --- code の構成要素(include/uapi/linux/filter.h) ------------------------------
# 命令クラス
BPF_LD, BPF_LDX, BPF_ST, BPF_STX, BPF_ALU, BPF_JMP, BPF_RET, BPF_MISC = (
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
)
# ロードのサイズ
BPF_W, BPF_H, BPF_B = 0x00, 0x08, 0x10
# ロードのモード
BPF_IMM, BPF_ABS, BPF_IND, BPF_MEM, BPF_LEN, BPF_MSH = 0x00, 0x20, 0x40, 0x60, 0x80, 0xA0
# ALU 演算
BPF_ADD, BPF_SUB, BPF_MUL, BPF_DIV, BPF_OR, BPF_AND, BPF_LSH, BPF_RSH, BPF_NEG, BPF_MOD, BPF_XOR = (
    0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0,
)
# ジャンプ条件
BPF_JA, BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET = 0x00, 0x10, 0x20, 0x30, 0x40
# オペランドの出どころ: K(即値) / X(索引レジスタ)。RET では A(アキュムレータ)
BPF_K, BPF_X, BPF_A = 0x00, 0x08, 0x10
# MISC
BPF_TAX, BPF_TXA = 0x00, 0x80

MAX_INSNS = 4096  # カーネルの BPF_MAXINSNS
MAX_JUMP = 255  # jt / jf は u8

_CLASS_MASK, _SIZE_MASK, _MODE_MASK, _OP_MASK, _SRC_MASK = 0x07, 0x18, 0xE0, 0xF0, 0x08


@dataclass(frozen=True, slots=True)
class BpfInsn:
    code: int
    jt: int = 0
    jf: int = 0
    k: int = 0

    def pack(self) -> bytes:
        """カーネルに渡す 8 バイト表現(ホストのバイトオーダー)。"""
        return _SOCK_FILTER.pack(self.code, self.jt, self.jf, self.k)


_SOCK_FILTER = struct.Struct("=HBBI")
assert _SOCK_FILTER.size == 8

BpfProgram = tuple[BpfInsn, ...]


def program_to_bytes(program: BpfProgram) -> bytes:
    return b"".join(insn.pack() for insn in program)


def validate_program(program: BpfProgram) -> None:
    """構造の検査(カーネルが拒否する典型的な不正を、取り付け前に手元で見つける)。"""
    n = len(program)
    if not 1 <= n <= MAX_INSNS:
        raise FilterError(f"BPF プログラムの長さが範囲外です: {n}(1〜{MAX_INSNS})")
    for i, insn in enumerate(program):
        if not (0 <= insn.code <= 0xFFFF and 0 <= insn.jt <= MAX_JUMP
                and 0 <= insn.jf <= MAX_JUMP and 0 <= insn.k <= 0xFFFFFFFF):
            raise FilterError(f"命令 {i}: フィールドが範囲外です")
        if insn.code & _CLASS_MASK == BPF_JMP:
            if insn.code & _OP_MASK == BPF_JA:
                targets = [i + 1 + insn.k]
            else:
                targets = [i + 1 + insn.jt, i + 1 + insn.jf]
            if any(t >= n for t in targets):
                raise FilterError(f"命令 {i}: ジャンプ先がプログラムの外です")
    if program[-1].code & _CLASS_MASK != BPF_RET:
        raise FilterError("最後の命令は RET でなければなりません")


# --- 逆アセンブル(tcpdump -d 風) ----------------------------------------------------

_SIZE_SUFFIX = {BPF_W: "", BPF_H: "h", BPF_B: "b"}
_ALU_NAMES = {
    BPF_ADD: "add", BPF_SUB: "sub", BPF_MUL: "mul", BPF_DIV: "div", BPF_OR: "or",
    BPF_AND: "and", BPF_LSH: "lsh", BPF_RSH: "rsh", BPF_NEG: "neg", BPF_MOD: "mod", BPF_XOR: "xor",
}
_JMP_NAMES = {BPF_JEQ: "jeq", BPF_JGT: "jgt", BPF_JGE: "jge", BPF_JSET: "jset"}


def format_insn(index: int, insn: BpfInsn) -> str:
    code = insn.code
    cls = code & _CLASS_MASK
    src = "x" if code & _SRC_MASK else f"#{_fmt_k(insn.k)}"

    if cls in (BPF_LD, BPF_LDX):
        base = "ld" if cls == BPF_LD else "ldx"
        size = _SIZE_SUFFIX.get(code & _SIZE_MASK, "?")
        mode = code & _MODE_MASK
        if mode == BPF_ABS:
            text, operand = f"{base}{size}", f"[{insn.k}]"
        elif mode == BPF_IND:
            text, operand = f"{base}{size}", f"[x + {insn.k}]"
        elif mode == BPF_IMM:
            text, operand = base, f"#{_fmt_k(insn.k)}"
        elif mode == BPF_LEN:
            text, operand = base, "#pktlen"
        elif mode == BPF_MSH:
            text, operand = f"{base}b", f"4*([{insn.k}]&0xf)"
        else:
            text, operand = f"{base}?", f"code={code:#06x} k={insn.k}"
    elif cls == BPF_ALU:
        op = code & _OP_MASK
        text, operand = _ALU_NAMES.get(op, "alu?"), ("" if op == BPF_NEG else src)
    elif cls == BPF_JMP:
        op = code & _OP_MASK
        if op == BPF_JA:
            text, operand = "ja", str(index + 1 + insn.k)
        else:
            name = _JMP_NAMES.get(op, "jmp?")
            return (f"({index:03d}) {name:<8} {src:<16} "
                    f"jt {index + 1 + insn.jt:<4} jf {index + 1 + insn.jf}")
    elif cls == BPF_RET:
        # 戻り値の出どころは code の 0x18 ビット: K(即値)=0x00 / A(アキュムレータ)=0x10
        text, operand = "ret", ("a" if code & 0x18 == BPF_A else f"#{insn.k}")
    elif cls == BPF_MISC:
        text, operand = ("tax" if code & 0xF8 == BPF_TAX else "txa"), ""
    else:
        text, operand = "?", f"code={code:#06x}"
    return f"({index:03d}) {text:<8} {operand}".rstrip()


def _fmt_k(k: int) -> str:
    return f"{k:#x}" if k > 9 else str(k)


def format_program(program: BpfProgram) -> str:
    """tcpdump -d に近い形式のテキスト。ジャンプ先は絶対位置で表示する。"""
    return "\n".join(format_insn(i, insn) for i, insn in enumerate(program))
