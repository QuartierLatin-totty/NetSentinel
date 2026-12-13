"""古典 BPF のインタプリタ(Python 実装)。

用途
  * 単体テスト: コンパイラが出した命令列を、特権なし・カーネルなしでパケットに適用して確かめる。
  * 将来: pcap ファイルのリプレイ(Step 5)に、ライブと同じフィルタを適用する。
  * カーネルの実行結果との照合(統合テスト)。

カーネルと同じ意味づけ
  * パケットの範囲外を読む命令に出会ったら、その場で「破棄」(戻り値 0)にする。
  * 0 除算も「破棄」。
  * ジャンプは前方のみなので、必ず終了する。
未対応(スクラッチメモリ ST/STX/LD MEM、負のオフセットの特殊領域)は ValueError にする。
"""

from __future__ import annotations

from netsentinel.bpf.program import (
    BPF_A, BPF_ABS, BPF_ADD, BPF_ALU, BPF_AND, BPF_B, BPF_DIV, BPF_H, BPF_IMM, BPF_IND, BPF_JA,
    BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JSET, BPF_LD, BPF_LDX, BPF_LEN, BPF_LSH, BPF_MISC,
    BPF_MOD, BPF_MSH, BPF_MUL, BPF_NEG, BPF_OR, BPF_RET, BPF_RSH, BPF_SUB, BPF_TAX, BPF_W, BPF_X,
    BPF_XOR, BpfProgram, validate_program,
)

_U32 = 0xFFFFFFFF


def run_filter(program: BpfProgram, packet: bytes, *, validated: bool = False) -> int:
    """program を packet に適用し、通すバイト数(0 なら破棄)を返す。

    validated=True は「この program は validate_program を通した(compile_filter の出力など)」と
    呼び出し側が保証するとき用で、呼び出しごとの検証を省く(大量のフレームに同じ program を使うため)。
    """
    if not validated:
        validate_program(program)
    a = x = 0
    pc = 0
    n = len(packet)

    def load(offset: int, size: int) -> int | None:
        if offset < 0 or offset + size > n:
            return None
        return int.from_bytes(packet[offset : offset + size], "big")

    while True:
        insn = program[pc]
        code, k = insn.code, insn.k
        cls = code & 0x07
        pc += 1

        if cls in (BPF_LD, BPF_LDX):
            mode, size_bits = code & 0xE0, code & 0x18
            size = {BPF_W: 4, BPF_H: 2, BPF_B: 1}[size_bits]
            if mode == BPF_IMM:
                value: int | None = k
            elif mode == BPF_LEN:
                value = n
            elif mode == BPF_ABS and cls == BPF_LD:
                value = load(_checked_offset(k), size)
            elif mode == BPF_IND and cls == BPF_LD:
                value = load(_checked_offset(x + k), size)
            elif mode == BPF_MSH and cls == BPF_LDX:
                raw = load(_checked_offset(k), 1)
                value = None if raw is None else (raw & 0x0F) << 2
            else:
                raise ValueError(f"未対応のロード命令: code={code:#06x}")
            if value is None:
                return 0  # 範囲外 → 破棄
            if cls == BPF_LD:
                a = value
            else:
                x = value

        elif cls == BPF_ALU:
            op = code & 0xF0
            operand = x if code & BPF_X else k
            if op == BPF_NEG:
                a = (-a) & _U32
            elif op == BPF_ADD:
                a = (a + operand) & _U32
            elif op == BPF_SUB:
                a = (a - operand) & _U32
            elif op == BPF_MUL:
                a = (a * operand) & _U32
            elif op in (BPF_DIV, BPF_MOD):
                if operand == 0:
                    return 0
                a = a // operand if op == BPF_DIV else a % operand
            elif op == BPF_OR:
                a |= operand
            elif op == BPF_AND:
                a &= operand
            elif op == BPF_XOR:
                a ^= operand
            elif op == BPF_LSH:
                a = (a << operand) & _U32 if operand < 32 else 0
            elif op == BPF_RSH:
                a = a >> operand if operand < 32 else 0
            else:
                raise ValueError(f"未対応の ALU 命令: code={code:#06x}")

        elif cls == BPF_JMP:
            op = code & 0xF0
            if op == BPF_JA:
                pc += k
            else:
                operand = x if code & BPF_X else k
                if op == BPF_JEQ:
                    cond = a == operand
                elif op == BPF_JGT:
                    cond = a > operand
                elif op == BPF_JGE:
                    cond = a >= operand
                elif op == BPF_JSET:
                    cond = (a & operand) != 0
                else:
                    raise ValueError(f"未対応のジャンプ命令: code={code:#06x}")
                pc += insn.jt if cond else insn.jf

        elif cls == BPF_RET:
            return a if code & 0x18 == BPF_A else k

        elif cls == BPF_MISC:
            if code & 0xF8 == BPF_TAX:
                x = a
            else:
                a = x

        else:
            raise ValueError(f"未対応の命令クラス: code={code:#06x}")


def _checked_offset(offset: int) -> int:
    # 0x80000000 以上は「負のオフセット」(SKF_AD_* などカーネル拡張)。ここでは扱わない。
    if offset >= 0x80000000:
        raise ValueError(f"未対応のオフセット(カーネル拡張): {offset:#x}")
    return offset
