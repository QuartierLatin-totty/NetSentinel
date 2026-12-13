"""TPACKET_V3 の mmap 受信リングによる生フレーム取得エンジン(Linux 専用・標準ライブラリのみ)。

なぜ必要か(Step 12 の測定で分かったこと)
  AfPacketEngine は recvmsg() で 1 フレームずつ受け取る。カーネルは届いたフレームを「ソケットの受信
  バッファ」に積むが、その大きさは net.core.rmem_max(既定 212,992 バイト)で頭打ちになる。
  フレーム 1 つが skb のオーバーヘッド込みで ~1 KiB 近く消費するので、実質 数百フレームしか溜められない。
  Python は GC や他スレッドで数 ms 止まることがあり、その間に溢れるとカーネルがフレームを捨てる
  (kernel_drops)。rmem_max を上げるには root の sysctl が必要で、agent の最小権限の方針に反する。

  mmap リング(PACKET_RX_RING)は、ソケットの受信バッファとは別に、カーネルが確保した連続メモリを
  ユーザー空間と共有する。サイズは setsockopt の引数で決まり rmem_max に縛られない。
  さらに 1 フレームごとの syscall が要らなくなる(ブロック単位で受け渡し、ユーザー側は mmap を読むだけ)。

仕組み(TPACKET_V3)
  リングは block_nr 個の「ブロック」(block_size バイト)でできている。カーネルはブロックにフレームを
  詰めていき、満杯になるか retire_blk_tov(ミリ秒)が経つとそのブロックを閉じて、先頭の block_status に
  TP_STATUS_USER を立てる(ユーザーに渡す)。ユーザーは中のフレームを読み終えたら block_status を 0
  (TP_STATUS_KERNEL)に戻してカーネルに返す。全ブロックがユーザー側にあるときに届いたフレームは
  カーネルが捨てて数える(PACKET_STATISTICS の drops)。

  ブロック先頭:  struct tpacket_block_desc { u32 version; u32 offset_to_priv; u32 block_status;
                  u32 num_pkts; u32 offset_to_first_pkt; u32 blk_len; u64 seq_num; ... }
  各フレーム   :  struct tpacket3_hdr(48 バイト)の直後に struct sockaddr_ll(pkttype が入る)。
                  フレーム本体は tpacket3_hdr の先頭から tp_mac バイト目に tp_snaplen バイト。

AfPacketEngine との違い・同じ点
  * 同じ CaptureEngine プロトコル。BPF の取り付け・snaplen・wire_len・方向の意味は同じ。
  * snaplen は BPF の "ret snaplen" でカーネルが切り詰める(フィルタが無くても必ず取り付ける)。
  * 時刻はカーネルがフレームを受け取った時刻(tp_sec/tp_nsec)。recv 時刻より正確。
  * リングを確保できない環境(古いカーネル・メモリ不足・コンテナの制限)では open() が CaptureError。
    呼び出し側で AfPacketEngine に切り替える(capture.engines.auto.AutoEngine)。

メモリ順序: カーネルは「フレームを書いてから block_status を立てる」、こちらは「読み終えてから
block_status を戻す」。x86 は store/load の順序が強いのでこのまま安全。ARM 等では本来バリアが要るが、
Python の 1 命令ごとにインタープリタを通る(= 十分な隙間がある)実装で、実害は確認されていない。
"""

from __future__ import annotations

import mmap
import select
import socket
import struct
from collections.abc import Callable
from types import TracebackType

from netsentinel.bpf import BpfProgram, compile_filter, parse_filter
from netsentinel.capture.engines.afpacket_engine import (
    DEFAULT_SNAPLEN,
    ETH_P_ALL,
    MAX_SNAPLEN,
    MIN_SNAPLEN,
    SOL_PACKET,
    attach_bpf,
)
from netsentinel.capture.interfaces_list import get_interface
from netsentinel.core.errors import CaptureError, CapturePermissionError
from netsentinel.core.models import CaptureStats, Direction, InterfaceInfo, LinkType, RawFrame

# include/uapi/linux/if_packet.h
PACKET_RX_RING = 5
PACKET_STATISTICS = 6
PACKET_VERSION = 10
TPACKET_V3 = 2
TP_STATUS_KERNEL = 0
TP_STATUS_USER = 1

# struct tpacket_req3 { u32 block_size, block_nr, frame_size, frame_nr, retire_blk_tov, sizeof_priv, feature_req_word; }
_REQ3 = struct.Struct("=7I")
# struct tpacket_stats_v3 { u32 packets; u32 drops; u32 freeze_q_cnt; } の先頭 8 バイトだけ読む
_STATS = struct.Struct("=II")

# struct tpacket_block_desc: version(0) offset_to_priv(4) | block_status(8) num_pkts(12)
#                            offset_to_first_pkt(16) blk_len(20)
_BLOCK_STATUS_OFF = 8
_U32 = struct.Struct("=I")
_BLOCK_HDR = struct.Struct("=III")  # num_pkts, offset_to_first_pkt, blk_len(offset 12 から)
_BLOCK_HDR_OFF = 12
_BLOCK_DESC_MIN = 48  # tpacket_block_desc の固定部分(これより後ろにフレームが来る)

# struct tpacket3_hdr(48 バイト)+ sockaddr_ll の先頭 11 バイト:
#   next_offset sec nsec snaplen len status | mac net | (rxhash vlan_tci vlan_tpid pad tp_padding[8]) = 20 バイト
#   sll: family protocol ifindex hatype pkttype
_PKT = struct.Struct("=IIIIIIHH20xHHiHB")
_PKT_SIZE = _PKT.size  # 59

PAGE_SIZE = mmap.PAGESIZE
DEFAULT_BLOCK_SIZE = 1024 * 1024
DEFAULT_RING_BYTES = 16 * 1024 * 1024
DEFAULT_RETIRE_MS = 10  # 閑散時の最大遅延(ブロックが満ちなくても、この時間で渡される)
MIN_BLOCKS = 4
_FRAME_SIZE = 2048  # V3 ではレイアウトに使われないが、カーネルが整合性を検査する(16 の倍数 ≥ 開いた hdr)

_DIRECTION_BY_PKTTYPE = {
    socket.PACKET_HOST: Direction.IN,
    socket.PACKET_OUTGOING: Direction.OUT,
}


def ring_geometry(ring_bytes: int, block_size: int = DEFAULT_BLOCK_SIZE) -> tuple[int, int, int, int]:
    """要求サイズ → (block_size, block_nr, frame_size, frame_nr)。

    block_size は PAGE_SIZE の倍数、frame_nr = (block_size / frame_size) * block_nr でなければ
    カーネルが EINVAL にする。ring_bytes が小さいときは block_size を縮めて MIN_BLOCKS 個を確保する。
    """
    if ring_bytes <= 0:
        raise ValueError(f"ring_bytes は正の値: {ring_bytes}")
    if block_size <= 0 or block_size % PAGE_SIZE:
        raise ValueError(f"block_size はページサイズ({PAGE_SIZE})の倍数: {block_size}")
    while block_size % (PAGE_SIZE * 2) == 0 and block_size > PAGE_SIZE and ring_bytes // block_size < MIN_BLOCKS:
        block_size //= 2
    block_nr = max(MIN_BLOCKS, ring_bytes // block_size)
    frames_per_block = block_size // _FRAME_SIZE
    return block_size, block_nr, _FRAME_SIZE, frames_per_block * block_nr


class RingEngine:
    """1 つのインターフェースを TPACKET_V3 の mmap リングで監視する CaptureEngine 実装。"""

    def __init__(
        self,
        interface: str,
        *,
        snaplen: int = DEFAULT_SNAPLEN,
        ring_bytes: int = DEFAULT_RING_BYTES,
        block_size: int = DEFAULT_BLOCK_SIZE,
        retire_ms: int = DEFAULT_RETIRE_MS,
        bpf_filter: str | None = None,
        lookup: Callable[[str], InterfaceInfo | None] = get_interface,
    ) -> None:
        if not MIN_SNAPLEN <= snaplen <= MAX_SNAPLEN:
            raise ValueError(f"snaplen は {MIN_SNAPLEN}〜{MAX_SNAPLEN} の範囲: {snaplen}")
        if retire_ms <= 0:
            raise ValueError(f"retire_ms は正の値: {retire_ms}")
        self._geometry = ring_geometry(ring_bytes, block_size)  # 不正なら ValueError
        if bpf_filter is not None:
            parse_filter(bpf_filter)
        self._name = interface
        self._snaplen = snaplen
        self._retire_ms = retire_ms
        self._filter_expr = bpf_filter if bpf_filter and bpf_filter.strip() else None
        self._program: BpfProgram | None = None
        self._lookup = lookup

        self._sock: socket.socket | None = None
        self._ring: mmap.mmap | None = None
        self._poller: select.poll | None = None
        self._ifindex = 0
        self._link_type = LinkType.ETHERNET
        # 現在読んでいるブロック
        self._blk = 0  # 次に見るブロックの番号
        self._cur_base = -1  # 読み中のブロックの先頭オフセット(読み中でなければ -1)
        self._cur_end = 0
        self._pos = 0  # 次のフレームの(リング内の)オフセット
        self._left = 0  # 現在のブロックに残っているフレーム数
        self._delivered = 0
        self._kernel_seen = 0
        self._kernel_drops = 0

    # --- ライフサイクル -----------------------------------------------------

    def open(self) -> None:
        if self._sock is not None:
            raise CaptureError("すでに open されています")

        info = self._lookup(self._name)
        if info is None:
            raise CaptureError(f"インターフェース '{self._name}' が見つかりません")
        if info.link_type is None or not info.capturable:
            raise CaptureError(
                f"インターフェース '{self._name}' はキャプチャ対象にできません "
                f"(admin_up={info.admin_up}, link_type={info.link_type})"
            )
        # フィルタが無くても必ず取り付ける: snaplen への切り詰めは BPF の "ret snaplen" が担う
        # (リングには recvmsg のようなバッファ長による切り詰めが無い)。
        program = compile_filter(self._filter_expr or "", link_type=info.link_type, snaplen=self._snaplen)
        block_size, block_nr, frame_size, frame_nr = self._geometry

        sock: socket.socket | None = None
        ring: mmap.mmap | None = None
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
            sock.setsockopt(SOL_PACKET, PACKET_VERSION, TPACKET_V3)
            attach_bpf(sock, program)  # bind() の前: フィルタなしのフレームが 1 つも入らない
            sock.setsockopt(
                SOL_PACKET, PACKET_RX_RING,
                _REQ3.pack(block_size, block_nr, frame_size, frame_nr, self._retire_ms, 0, 0),
            )
            ring = mmap.mmap(sock.fileno(), block_size * block_nr, mmap.MAP_SHARED,
                             mmap.PROT_READ | mmap.PROT_WRITE)
            sock.bind((self._name, ETH_P_ALL))
            sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, _STATS.size)  # 開始前の分を捨てる
        except PermissionError as exc:
            self._release(sock, ring)
            raise CapturePermissionError(
                "AF_PACKET ソケットの作成に権限(CAP_NET_RAW)が必要です(docs/agent-privileges.md)"
            ) from exc
        except (OSError, ValueError) as exc:
            self._release(sock, ring)
            raise CaptureError(f"'{self._name}' の受信リング({block_size * block_nr // 1024} KiB)を"
                               f"開始できません: {exc}") from exc

        sock.setblocking(False)
        self._poller = select.poll()
        self._poller.register(sock.fileno(), select.POLLIN)
        self._sock, self._ring = sock, ring
        self._program = program
        self._ifindex = info.index
        self._link_type = info.link_type
        self._blk = 0
        self._cur_base, self._left = -1, 0
        self._delivered = self._kernel_seen = self._kernel_drops = 0

    @staticmethod
    def _release(sock: socket.socket | None, ring: mmap.mmap | None) -> None:
        if ring is not None:
            ring.close()
        if sock is not None:
            sock.close()

    def close(self) -> None:
        sock, ring = self._sock, self._ring
        self._sock = self._ring = self._poller = None
        self._cur_base, self._left = -1, 0
        if sock is None:
            return
        try:
            self._accumulate_kernel_stats(sock)
        except OSError:
            pass
        self._release(sock, ring)

    def __enter__(self) -> RingEngine:
        self.open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # --- 受信 ---------------------------------------------------------------

    def recv(self, timeout: float | None = None) -> RawFrame | None:
        ring = self._ring
        if ring is None:
            raise CaptureError("open されていません")
        if self._left:
            return self._next_frame(ring)

        # 読み終えたブロックはカーネルへ返す(返さないとリングが詰まり、カーネルが捨て始める)
        if self._cur_base >= 0:
            self._finish_block(ring)
        block_size, block_nr = self._geometry[0], self._geometry[1]
        waited = False
        while True:
            base = self._blk * block_size
            if _U32.unpack_from(ring, base + _BLOCK_STATUS_OFF)[0] & TP_STATUS_USER:
                num_pkts, first, blk_len = _BLOCK_HDR.unpack_from(ring, base + _BLOCK_HDR_OFF)
                if num_pkts == 0:  # 空ブロック(通常は渡されない): そのまま返す
                    _U32.pack_into(ring, base + _BLOCK_STATUS_OFF, TP_STATUS_KERNEL)
                    self._blk = (self._blk + 1) % block_nr
                    continue
                if blk_len > block_size or first < _BLOCK_DESC_MIN or first + _PKT_SIZE > blk_len:
                    raise CaptureError(f"受信リングのブロックが不正です(blk_len={blk_len}, first={first})")
                self._cur_base, self._cur_end = base, base + blk_len
                self._pos, self._left = base + first, num_pkts
                return self._next_frame(ring)
            if waited or not timeout or timeout <= 0 or self._poller is None:
                return None
            try:
                self._poller.poll(timeout * 1000.0)
            except OSError as exc:
                raise CaptureError(f"受信待ちに失敗しました: {exc}") from exc
            waited = True  # 待つのは 1 回だけ(起きたあと何も無ければ、呼び出し側のループに戻す)

    def _next_frame(self, ring: mmap.mmap) -> RawFrame:
        pos = self._pos
        if pos + _PKT_SIZE > self._cur_end:
            raise CaptureError("受信リングのフレーム位置が不正です(ブロックの範囲外)")
        (next_off, sec, nsec, snap, wire, _status, mac, _net,
         _fam, _proto, _ifx, _hat, pkttype) = _PKT.unpack_from(ring, pos)
        cap = snap if snap < self._snaplen else self._snaplen
        start = pos + mac
        if start + cap > self._cur_end:
            raise CaptureError("受信リングのフレーム本体が不正です(ブロックの範囲外)")
        data = ring[start:start + cap]
        self._left -= 1
        self._pos = pos + next_off
        self._delivered += 1
        return RawFrame(
            ts_ns=sec * 1_000_000_000 + nsec,
            data=data,
            wire_len=wire if wire > cap else cap,
            cap_len=cap,
            ifindex=self._ifindex,
            link_type=self._link_type,
            direction=_DIRECTION_BY_PKTTYPE.get(pkttype, Direction.OTHER),
            iface=self._name,
        )

    def _finish_block(self, ring: mmap.mmap) -> None:
        _U32.pack_into(ring, self._cur_base + _BLOCK_STATUS_OFF, TP_STATUS_KERNEL)
        self._blk = (self._blk + 1) % self._geometry[1]
        self._cur_base, self._left = -1, 0

    # --- 統計 ---------------------------------------------------------------

    def stats(self) -> CaptureStats:
        if self._sock is not None:
            try:
                self._accumulate_kernel_stats(self._sock)
            except OSError as exc:
                raise CaptureError(f"統計の取得に失敗しました: {exc}") from exc
        return CaptureStats(self._delivered, self._kernel_seen, self._kernel_drops)

    @property
    def bpf_program(self) -> BpfProgram | None:
        return self._program

    @property
    def ring_bytes(self) -> int:
        """実際に確保するリングの大きさ(バイト)。"""
        return self._geometry[0] * self._geometry[1]

    @property
    def mode(self) -> str:
        return "ring"

    def _accumulate_kernel_stats(self, sock: socket.socket) -> None:
        packets, drops = _STATS.unpack(sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, _STATS.size))
        self._kernel_seen += packets
        self._kernel_drops += drops
