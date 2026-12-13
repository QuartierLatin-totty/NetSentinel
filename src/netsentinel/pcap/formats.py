"""pcap / pcapng の形式定義(定数と、LINKTYPE との対応)。

仕様の出典(どちらも公開仕様。実装はここから起こしている):
  * pcap (libpcap file format)       : https://www.tcpdump.org/manpages/pcap-savefile.5.html
  * pcapng (PCAP Next Generation)    : https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/
"""

from __future__ import annotations

from netsentinel.core.models import LinkType

# ---- classic pcap ----
MAGIC_USEC = 0xA1B2C3D4  # タイムスタンプの小数部がマイクロ秒
MAGIC_NSEC = 0xA1B23C4D  # 同、ナノ秒
PCAP_VERSION = (2, 4)
PCAP_FILE_HEADER_SIZE = 24  # magic u32, major u16, minor u16, thiszone i32, sigfigs u32, snaplen u32, network u32
PCAP_RECORD_HEADER_SIZE = 16  # ts_sec u32, ts_frac u32, incl_len u32, orig_len u32
LINKTYPE_MASK = 0x03FFFFFF  # network フィールドの上位ビットは FCS 長などの拡張(libpcap と同じマスク)

# ---- pcapng ----
BLOCK_SHB = 0x0A0D0D0A  # Section Header Block
BLOCK_IDB = 0x00000001  # Interface Description Block
BLOCK_PB = 0x00000002  # (廃止された) Packet Block
BLOCK_SPB = 0x00000003  # Simple Packet Block(タイムスタンプなし)
BLOCK_EPB = 0x00000006  # Enhanced Packet Block
BYTE_ORDER_MAGIC = 0x1A2B3C4D
OPT_END = 0
OPT_SHB_USERAPPL = 4
OPT_IF_NAME = 2
OPT_IF_TSRESOL = 9
OPT_IF_TSOFFSET = 14
OPT_EPB_FLAGS = 2
EPB_DIR_MASK = 0b11  # epb_flags の下位2ビット: 0=不明 1=inbound 2=outbound

# ---- 安全上限(信頼できないファイルを読むための上限。libpcap の MAXIMUM_SNAPLEN と同じ 256KiB) ----
MAX_CAPLEN = 262144
MAX_BLOCK_LEN = 16 * 1024 * 1024  # pcapng のブロック全体の上限(巨大な長さ指定でメモリを食わせる攻撃への備え)

DEFAULT_SNAPLEN = 262144

# pcap の LINKTYPE → NetSentinel の LinkType。対応表にないものは「未対応」として扱う。
_LINKTYPES: dict[int, LinkType] = {
    1: LinkType.ETHERNET,  # LINKTYPE_ETHERNET
    101: LinkType.RAW_IP,  # LINKTYPE_RAW(IPv4/IPv6 を、バージョン番号で判別)
    228: LinkType.RAW_IP,  # LINKTYPE_IPV4(IPv4 のみ。RAW_IP の部分集合)
    229: LinkType.RAW_IP,  # LINKTYPE_IPV6
}


def link_type_from_pcap(number: int) -> LinkType | None:
    """pcap の LINKTYPE 番号 → LinkType。未対応なら None。"""
    return _LINKTYPES.get(number)
