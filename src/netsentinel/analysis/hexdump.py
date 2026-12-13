"""16 進ダンプ(パケット詳細の「16 進数表示」)。tcpdump -X / xxd と同じ見た目。"""

from __future__ import annotations


def hexdump(data: bytes, *, width: int = 16, start: int = 0) -> str:
    """`0000  45 00 00 3c ...  |E..<...|` 形式。表示できない文字(制御文字・非 ASCII)は `.` にする。

    表示用の文字列を作るだけで、ペイロードを加工・保存はしない。UI に出すときは、さらにエスケープすること。
    """
    if width < 1:
        raise ValueError("width は 1 以上")
    lines = []
    for pos in range(0, len(data), width):
        chunk = data[pos:pos + width]
        hexes = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{start + pos:04x}  {hexes:<{width * 3 - 1}}  |{text}|")
    return "\n".join(lines)
