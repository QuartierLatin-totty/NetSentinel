"""保存済みフレーム(pcap など)に、カーネルに渡すのと同じフィルタ式を適用する。

ライブキャプチャではカーネルが BPF を実行する。ここでは、同じコンパイラが作った命令列を
Python のインタプリタで実行する(速度は劣るが、結果はカーネルと一致することをテストで確認済み)。

注意: 保存済みフレームは snaplen で切り詰められていることがある。フィルタが見たいバイト
(ポート番号など)が切り詰めで失われていれば、そのフレームは「一致しない」と判定される
(カーネルでの挙動と同じ)。
"""

from __future__ import annotations

from netsentinel.bpf.compiler import compile_filter
from netsentinel.bpf.program import BpfProgram
from netsentinel.bpf.vm import run_filter
from netsentinel.core.errors import FilterError
from netsentinel.core.models import LinkType, RawFrame


class FrameFilter:
    """フィルタ式を RawFrame に適用する呼び出し可能オブジェクト: `FrameFilter("tcp port 443")(frame) -> bool`。

    リンク層(Ethernet / RAW_IP)ごとに命令列が変わるので、生成時にリンク層ごとにコンパイルしておく。
    構文エラーなど、どのリンク層でも使えない式は、生成時に(最初のフレームを待たずに)FilterError になる。
    一部のリンク層でだけ使えない式(例: `arp` は Ethernet のみ)は、そのリンク層のフレームが来た時点で
    FilterError にする(黙って「一致なし」にすると、フィルタの間違いに気づけないため)。
    """

    def __init__(self, expression: str) -> None:
        self.expression = expression
        self._programs: dict[LinkType, BpfProgram] = {}
        self._errors: dict[LinkType, FilterError] = {}
        for link_type in LinkType:
            try:
                self._programs[link_type] = compile_filter(expression, link_type=link_type)
            except FilterError as exc:
                self._errors[link_type] = exc
        if not self._programs:
            raise next(iter(self._errors.values()))

    def __call__(self, frame: RawFrame) -> bool:
        program = self._programs.get(frame.link_type)
        if program is None:
            raise FilterError(f"このフィルタは {frame.link_type.name} のフレームには使えません: {self._errors[frame.link_type]}")
        return run_filter(program, frame.data, validated=True) > 0  # compile_filter が検証済み
