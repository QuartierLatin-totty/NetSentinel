"""pcap / pcapng ファイルの読み取り。ファイル先頭の数バイトで形式を自動判別する。

対応するもの
  * classic pcap: リトル/ビッグエンディアン × マイクロ秒/ナノ秒(4通りのマジックナンバー)
  * pcapng      : SHB / IDB / EPB(+ if_tsresol, if_tsoffset, if_name, epb_flags)。SHB が複数あってもよい。
                  SPB(タイムスタンプなし)と未知のブロックは読み飛ばす(SPB は skipped に数える)。

方針(信頼できないファイルを読む前提)
  * 壊れた形式は PcapError。サイズの上限(MAX_CAPLEN / MAX_BLOCK_LEN)を超える指定は、読む前に拒否する。
  * 末尾が途中で切れている(キャプチャの最中にプロセスが死んだ、等)のは異常ではなく `truncated=True`
    にして、そこまでのフレームを返す。tcpdump も同様に警告だけで読み進める。
  * 未対応の LINKTYPE のフレームは `skipped` に数えて読み飛ばす(classic は1ファイル1種類なので、開く時点でエラー)。
  * ファイルにはない情報(classic の方向と ifindex)は、direction=OTHER / ifindex=0 にする。
"""

from __future__ import annotations

import os
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from types import TracebackType
from typing import BinaryIO

from netsentinel.core.errors import PcapError
from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.pcap import formats as fmt
from netsentinel.pcap._buffer import ChunkedReader

_PCAP_MAGICS: dict[bytes, tuple[str, bool]] = {
    # 先頭4バイト(そのままのバイト列) → (struct のエンディアン接頭辞, ナノ秒か)
    struct.pack("<I", fmt.MAGIC_USEC): ("<", False),
    struct.pack(">I", fmt.MAGIC_USEC): (">", False),
    struct.pack("<I", fmt.MAGIC_NSEC): ("<", True),
    struct.pack(">I", fmt.MAGIC_NSEC): (">", True),
}
_SHB_TYPE_BYTES = struct.pack("<I", fmt.BLOCK_SHB)  # 0x0A0D0D0A は回文なのでエンディアンに依存しない


@dataclass(slots=True)
class _Interface:
    link_type: LinkType | None  # None = 未対応のリンク層
    name: str = ""
    ts_numerator: int = 1_000  # ticks → ns は  ticks * numerator // denominator(既定はマイクロ秒 = 1000 倍)
    ts_denominator: int = 1
    ts_offset_ns: int = 0


class PcapReader:
    """RawFrame を順に返すイテレータ。`for frame in PcapReader(path)` か、with 文で使う。"""

    def __init__(self, source: str | os.PathLike[str] | BinaryIO) -> None:
        self._owns_file = not hasattr(source, "read")
        self._file: BinaryIO = open(source, "rb") if self._owns_file else source  # type: ignore[arg-type,assignment]
        self._reader = ChunkedReader(self._file)
        self.frames = 0  # ここまでに返したフレーム数
        self.skipped = 0  # 未対応のリンク層などで読み飛ばしたフレーム数
        self.truncated = False  # 末尾が途中で切れていた
        self.format = ""  # "pcap" | "pcapng"
        self.snaplen = 0  # classic のヘッダの snaplen(pcapng は interface ごとなので 0)
        self.nanosecond = False  # classic のタイムスタンプがナノ秒形式か
        self.link_type: LinkType | None = None  # classic のリンク層(pcapng は frame ごと)
        self._iterated = False
        try:
            self._read_file_header()
        except BaseException:
            self.close()
            raise

    # ---- 後始末 ----
    def close(self) -> None:
        if self._owns_file and not self._file.closed:
            self._file.close()

    def __enter__(self) -> PcapReader:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()

    # ---- 先頭の判別 ----
    def _read_file_header(self) -> None:
        magic = self._reader.take(4)
        if magic is None:
            raise PcapError("空のファイル、または pcap / pcapng ではありません(4バイトに満たない)")
        if magic in _PCAP_MAGICS:
            self._endian, self.nanosecond = _PCAP_MAGICS[magic]
            self.format = "pcap"
            self._read_pcap_header()
        elif magic == _SHB_TYPE_BYTES:
            self.format = "pcapng"
            self._pending_shb_prefix = magic
        else:
            raise PcapError(f"pcap / pcapng ではありません(先頭 4 バイト: {magic.hex()})")

    def _read_pcap_header(self) -> None:
        rest = self._reader.take(fmt.PCAP_FILE_HEADER_SIZE - 4)
        if rest is None:
            raise PcapError("pcap のファイルヘッダが途中で切れています")
        major, minor, _zone, _sigfigs, snaplen, network = struct.unpack(self._endian + "HHiIII", rest)
        if major != 2:
            raise PcapError(f"未対応の pcap バージョンです: {major}.{minor}(2.x のみ対応)")
        self.snaplen = snaplen
        number = network & fmt.LINKTYPE_MASK
        link_type = fmt.link_type_from_pcap(number)
        if link_type is None:
            raise PcapError(f"未対応のリンク層タイプです: LINKTYPE {number}(対応: Ethernet=1, RAW=101/228/229)")
        self.link_type = link_type

    # ---- 反復 ----
    def __iter__(self) -> Iterator[RawFrame]:
        if self._iterated:
            raise PcapError("PcapReader は1回しか反復できません(開き直してください)")
        self._iterated = True
        return self._iter_pcap() if self.format == "pcap" else self._iter_pcapng()

    # ---- classic ----
    def _iter_pcap(self) -> Iterator[RawFrame]:
        record = struct.Struct(self._endian + "IIII")
        frac_to_ns = 1 if self.nanosecond else 1_000
        link_type = self.link_type
        assert link_type is not None
        take = self._reader.take
        while True:
            if self._reader.at_eof():
                return
            header = take(fmt.PCAP_RECORD_HEADER_SIZE)
            if header is None:
                self.truncated = True
                return
            ts_sec, ts_frac, incl_len, orig_len = record.unpack(header)
            if incl_len > fmt.MAX_CAPLEN:
                raise PcapError(f"レコードが大きすぎます: incl_len={incl_len}(上限 {fmt.MAX_CAPLEN})"
                                f"。ファイルが壊れている可能性があります(オフセット {self._reader.offset})")
            if incl_len > orig_len:
                raise PcapError(f"レコードの形式が不正です: incl_len={incl_len} > orig_len={orig_len}"
                                f"(オフセット {self._reader.offset})")
            data = take(incl_len)
            if data is None:
                self.truncated = True
                return
            self.frames += 1
            yield RawFrame(ts_ns=ts_sec * 1_000_000_000 + ts_frac * frac_to_ns, data=data, wire_len=orig_len,
                           cap_len=incl_len, ifindex=0, link_type=link_type, direction=Direction.OTHER)

    # ---- pcapng ----
    def _iter_pcapng(self) -> Iterator[RawFrame]:
        interfaces: list[_Interface] = []
        endian = "<"
        take = self._reader.take
        first = True
        while True:
            if first:
                first = False
                head = self._pending_shb_prefix
            else:
                if self._reader.at_eof():
                    return
                head = take(4)
                if head is None:
                    self.truncated = True
                    return
            if head == _SHB_TYPE_BYTES:
                section = self._read_shb()
                if section is None:
                    self.truncated = True
                    return
                endian = section
                interfaces = []  # 新しいセクションでは、インターフェース番号が振り直される
                continue
            btype = struct.unpack(endian + "I", head)[0]
            length_raw = take(4)
            if length_raw is None:
                self.truncated = True
                return
            total = struct.unpack(endian + "I", length_raw)[0]
            body = self._read_block_body(total)
            if body is None:
                self.truncated = True
                return
            if btype == fmt.BLOCK_IDB:
                interfaces.append(self._parse_idb(body, endian))
            elif btype == fmt.BLOCK_EPB:
                frame = self._parse_epb(body, endian, interfaces)
                if frame is not None:
                    self.frames += 1
                    yield frame
            elif btype == fmt.BLOCK_SPB:
                self.skipped += 1  # タイムスタンプがなく、時系列解析に使えない
            # それ以外(NRB / ISB / カスタム / 廃止の PB など)は読み飛ばす

    def _read_block_body(self, total: int) -> bytes | None:
        """type と total_length を読んだ後の、ブロックの中身(末尾の total_length の複製は検査して除く)。"""
        if total < 12 or total % 4 or total > fmt.MAX_BLOCK_LEN:
            raise PcapError(f"pcapng のブロック長が不正です: {total}(オフセット {self._reader.offset})")
        rest = self._reader.take(total - 8)
        if rest is None:
            return None
        return self._check_trailer(rest, total)

    def _check_trailer(self, rest: bytes, total: int) -> bytes:
        body, trailer = rest[:-4], rest[-4:]
        if int.from_bytes(trailer, self._endian_name) != total:
            raise PcapError(f"pcapng のブロックの先頭と末尾で長さが一致しません(オフセット {self._reader.offset})")
        return body

    def _read_shb(self) -> str | None:
        """SHB を読み、そのセクションのエンディアン接頭辞を返す。途中で切れていたら None。"""
        prefix = self._reader.take(8)  # total_length(4)+ byte-order magic(4)
        if prefix is None:
            return None
        bom = prefix[4:8]
        if bom == struct.pack("<I", fmt.BYTE_ORDER_MAGIC):
            endian = "<"
        elif bom == struct.pack(">I", fmt.BYTE_ORDER_MAGIC):
            endian = ">"
        else:
            raise PcapError(f"pcapng のバイトオーダーマジックが不正です: {bom.hex()}")
        self._endian_name = "little" if endian == "<" else "big"
        total = struct.unpack(endian + "I", prefix[:4])[0]
        if total < 28 or total % 4 or total > fmt.MAX_BLOCK_LEN:
            raise PcapError(f"pcapng の SHB の長さが不正です: {total}")
        rest = self._reader.take(total - 12)  # 残り: version(4) section_length(8) options... trailer(4)
        if rest is None:
            return None
        body = self._check_trailer(rest, total)
        major, _minor = struct.unpack(endian + "HH", body[:4])
        if major != 1:
            raise PcapError(f"未対応の pcapng バージョンです: {major}.x(1.x のみ対応)")
        return endian

    def _parse_idb(self, body: bytes, endian: str) -> _Interface:
        if len(body) < 8:
            raise PcapError("pcapng の IDB が短すぎます")
        linktype, _reserved, _snaplen = struct.unpack(endian + "HHI", body[:8])
        interface = _Interface(link_type=fmt.link_type_from_pcap(linktype))
        for code, value in _iter_options(body[8:], endian):
            if code == fmt.OPT_IF_NAME:
                interface.name = value.decode("utf-8", errors="replace")
            elif code == fmt.OPT_IF_TSRESOL and len(value) == 1:
                interface.ts_numerator, interface.ts_denominator = _resolution(value[0])
            elif code == fmt.OPT_IF_TSOFFSET and len(value) == 8:
                interface.ts_offset_ns = struct.unpack(endian + "q", value)[0] * 1_000_000_000
        return interface

    def _parse_epb(self, body: bytes, endian: str, interfaces: list[_Interface]) -> RawFrame | None:
        if len(body) < 20:
            raise PcapError("pcapng の EPB が短すぎます")
        iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(endian + "IIIII", body[:20])
        if iface_id >= len(interfaces):
            raise PcapError(f"EPB が、定義されていないインターフェース {iface_id} を参照しています")
        if cap_len > fmt.MAX_CAPLEN:
            raise PcapError(f"EPB が大きすぎます: cap_len={cap_len}(上限 {fmt.MAX_CAPLEN})")
        if cap_len > orig_len:
            raise PcapError(f"EPB の形式が不正です: cap_len={cap_len} > orig_len={orig_len}")
        padded = (cap_len + 3) & ~3
        if 20 + padded > len(body):
            raise PcapError("EPB のデータ長がブロック長を超えています")
        interface = interfaces[iface_id]
        if interface.link_type is None:
            self.skipped += 1
            return None
        direction = Direction.OTHER
        for code, value in _iter_options(body[20 + padded:], endian):
            if code == fmt.OPT_EPB_FLAGS and len(value) == 4:
                flags = struct.unpack(endian + "I", value)[0] & fmt.EPB_DIR_MASK
                direction = {1: Direction.IN, 2: Direction.OUT}.get(flags, Direction.OTHER)
        ticks = (ts_high << 32) | ts_low
        ts_ns = ticks * interface.ts_numerator // interface.ts_denominator + interface.ts_offset_ns
        return RawFrame(ts_ns=ts_ns, data=body[20:20 + cap_len], wire_len=orig_len, cap_len=cap_len,
                        ifindex=iface_id, link_type=interface.link_type, direction=direction, iface=interface.name)


def _resolution(byte: int) -> tuple[int, int]:
    """if_tsresol の1バイト → (ticks→ns の分子, 分母)。最上位ビットが 0 なら 10^-n 秒、1 なら 2^-n 秒。"""
    n = byte & 0x7F
    if byte & 0x80:
        return 1_000_000_000, 1 << n
    if n <= 9:
        return 10 ** (9 - n), 1
    return 1, 10 ** (n - 9)


def _iter_options(raw: bytes, endian: str) -> Iterator[tuple[int, bytes]]:
    """pcapng のオプション列(code u16, length u16, 値を 4 バイト境界まで詰めたもの)を取り出す。"""
    pos = 0
    while pos + 4 <= len(raw):
        code, length = struct.unpack_from(endian + "HH", raw, pos)
        if code == fmt.OPT_END:
            return
        start = pos + 4
        if start + length > len(raw):
            raise PcapError("pcapng のオプションの長さがブロックを超えています")
        yield code, raw[start:start + length]
        pos = start + ((length + 3) & ~3)
