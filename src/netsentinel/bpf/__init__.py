"""古典 BPF: フィルタ式のコンパイラ、命令列の表現、検証用インタプリタ。

特権もカーネルも不要な純粋なロジックだけを置く(core 以外に依存しない)。
ソケットへの取り付け(SO_ATTACH_FILTER)は capture 層の責任。
"""

from netsentinel.bpf.compiler import compile_filter, parse_filter
from netsentinel.bpf.offline import FrameFilter
from netsentinel.bpf.program import (
    BpfInsn,
    BpfProgram,
    format_program,
    program_to_bytes,
    validate_program,
)
from netsentinel.bpf.vm import run_filter

__all__ = [
    "BpfInsn",
    "BpfProgram",
    "FrameFilter",
    "compile_filter",
    "format_program",
    "parse_filter",
    "program_to_bytes",
    "run_filter",
    "validate_program",
]
