"""AF_PACKET による生フレーム取得エンジン(Linux 専用・標準ライブラリのみ)。

仕組み
  socket(AF_PACKET, SOCK_RAW) は、NIC のドライバが受け渡すフレームを「リンク層ヘッダ込み」で
  そのまま受け取れるソケット。tcpdump / Wireshark が内部で使っているのと同じ仕組み。
  受信(IN)だけでなく、自分が送信した(OUT)フレームも見える。

この実装の方針
  * 非特権のコードに任せられる処理(解析など)は一切しない。バイト列とメタ情報を RawFrame にするだけ。
  * プロミスキャスモードは有効にしない。見えるのは「このPCが送受信するフレーム」だけで、
    他のホスト宛てのフレームは(たまたま届いても)OTHER として区別される。
  * フィルタ(bpf_filter="tcp port 443" など)は netsentinel.bpf で BPF 命令列にコンパイルし、
    bind() の前に SO_ATTACH_FILTER で取り付ける。不要なフレームはカーネル内で捨てられ、
    ユーザー空間にもソケットのキューにも上がってこない(取りこぼしの削減にも効く)。
  * snaplen はカーネルが recvmsg のバッファ長で切り詰める。ペイロードを既定で保持しない
    という方針を、取得の入口で物理的に担保する(wire_len は元の長さのまま保持)。

特権: CAP_NET_RAW が必要(root で実行するか、`setcap cap_net_raw+ep` を実行ファイルに付与)。
"""

from __future__ import annotations

import ctypes
import select
import socket
import struct
import time
from collections.abc import Callable, Iterable
from types import TracebackType

from netsentinel.bpf import BpfProgram, compile_filter, parse_filter
from netsentinel.capture.interfaces_list import get_interface
from netsentinel.core.errors import CaptureError, CapturePermissionError
from netsentinel.core.models import CaptureStats, Direction, InterfaceInfo, LinkType, RawFrame

# Python の socket モジュールには無い定数(include/uapi/linux/if_packet.h, linux/socket.h)
SOL_PACKET = 263
PACKET_STATISTICS = 6
PACKET_AUXDATA = 8
SO_ATTACH_FILTER = 26
ETH_P_ALL = 0x0003  # 全プロトコル

# カーネル構造体はホストのバイトオーダーで渡される(ワイヤ形式のような固定の LE ではない)ので "=" を使う。
# struct tpacket_auxdata { u32 status; u32 len; u32 snaplen; u16 mac; u16 net; u16 vlan_tci; u16 vlan_tpid; }
_AUXDATA = struct.Struct("=IIIHHHH")
# struct tpacket_stats { u32 packets; u32 drops; }
_STATS = struct.Struct("=II")
_ANCILLARY_BUFSIZE = socket.CMSG_SPACE(_AUXDATA.size)

MIN_SNAPLEN = 14  # Ethernet ヘッダ1つ分
MAX_SNAPLEN = 65535
DEFAULT_SNAPLEN = 256
DEFAULT_RCVBUF = 4 * 1024 * 1024  # net.core.rmem_max を超える分はカーネルに切り詰められる


class _SockFilter(ctypes.Structure):
    """struct sock_filter(1命令 8 バイト)。"""

    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class _SockFprog(ctypes.Structure):
    """struct sock_fprog { unsigned short len; struct sock_filter *filter; }

    filter は「命令列へのポインタ」なので、bytes を渡すだけでは済まず ctypes が必要になる
    (len と pointer の間のパディングも ctypes が正しく入れてくれる)。
    """

    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(_SockFilter))]


def attach_bpf(sock: socket.socket, program: BpfProgram) -> None:
    """プログラムをソケットに取り付ける。以後、カーネルが一致したフレームだけをキューに入れる。

    カーネルは取り付け時に命令列を検証し、不正なら EINVAL を返す(OSError になる)。
    """
    instructions = (_SockFilter * len(program))(*[_SockFilter(i.code, i.jt, i.jf, i.k) for i in program])
    fprog = _SockFprog(len(program), instructions)
    # instructions はこの呼び出しが終わるまで生きている必要がある(fprog は生ポインタを持つだけ)
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, bytes(fprog))


def direction_from_pkttype(pkttype: int) -> Direction:
    """sockaddr_ll.sll_pkttype → Direction。

    PACKET_HOST(自分宛て)→ IN、PACKET_OUTGOING(自分が送信)→ OUT。
    BROADCAST / MULTICAST / OTHERHOST などは OTHER にまとめる。
    """
    if pkttype == socket.PACKET_OUTGOING:
        return Direction.OUT
    if pkttype == socket.PACKET_HOST:
        return Direction.IN
    return Direction.OTHER


def wire_len_from_ancillary(ancdata: Iterable[tuple[int, int, bytes]], fallback: int) -> int:
    """PACKET_AUXDATA の補助データから、切り詰め前の元のフレーム長(tp_len)を取り出す。

    スナップ長より大きいフレームでは、recvmsg が返すバイト列は切り詰められていて、
    元の長さは補助データでしか分からない。見つからなければ fallback(受信したバイト数)を返す。
    """
    for level, kind, payload in ancdata:
        if level == SOL_PACKET and kind == PACKET_AUXDATA and len(payload) >= _AUXDATA.size:
            _status, tp_len, *_ = _AUXDATA.unpack_from(payload)
            return max(tp_len, fallback)  # 元の長さが受信量より小さいことはあり得ない
    return fallback


class AfPacketEngine:
    """1つのインターフェースを AF_PACKET で監視する CaptureEngine 実装。"""

    def __init__(
        self,
        interface: str,
        *,
        snaplen: int = DEFAULT_SNAPLEN,
        rcvbuf: int = DEFAULT_RCVBUF,
        bpf_filter: str | None = None,
        lookup: Callable[[str], InterfaceInfo | None] = get_interface,
    ) -> None:
        if not MIN_SNAPLEN <= snaplen <= MAX_SNAPLEN:
            raise ValueError(f"snaplen は {MIN_SNAPLEN}〜{MAX_SNAPLEN} の範囲: {snaplen}")
        if rcvbuf <= 0:
            raise ValueError(f"rcvbuf は正の値: {rcvbuf}")
        if bpf_filter is not None:
            parse_filter(bpf_filter)  # 構文エラーは open() を待たずここで FilterError にする
        self._name = interface
        self._snaplen = snaplen
        self._rcvbuf = rcvbuf
        self._filter_expr = bpf_filter if bpf_filter and bpf_filter.strip() else None
        self._program: BpfProgram | None = None
        self._lookup = lookup  # テストで差し替えるための口

        self._sock: socket.socket | None = None
        self._ifindex = 0
        self._link_type = LinkType.ETHERNET
        self._poller: select.poll | None = None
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

        # フィルタはソケットを作る前にコンパイルする(式の誤りで、権限が要る処理まで進まないように)。
        # コンパイル結果はリンク種別(L2 ヘッダの有無)に依存するので、ここで初めて作れる。
        program = (
            compile_filter(self._filter_expr, link_type=info.link_type, snaplen=self._snaplen)
            if self._filter_expr is not None
            else None
        )

        sock: socket.socket | None = None
        try:
            # プロトコルを 0 で作り、bind() で ETH_P_ALL を指定する。
            # socket() の時点で ETH_P_ALL を渡すと、bind() までの間に「全インターフェース」の
            # フレームがキューに溜まってしまうため。
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self._rcvbuf)
            sock.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)  # 元のフレーム長を補助データで受け取る
            if program is not None:
                # bind() の「前」に取り付ける。bind 前のソケットは何も受信していないので、
                # フィルタなしのフレームが一瞬でもキューに入ることがない。
                attach_bpf(sock, program)
            sock.bind((self._name, ETH_P_ALL))
            sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, _STATS.size)  # 読むと0に戻る: 開始前の分を捨てる
        except PermissionError as exc:
            if sock is not None:
                sock.close()
            raise CapturePermissionError(
                "AF_PACKET ソケットの作成に権限(CAP_NET_RAW)が必要です。"
                "開発中は sudo で、それ以外は setcap cap_net_raw+ep か systemd の AmbientCapabilities で"
                "権限を与えてください(docs/agent-privileges.md)"
            ) from exc
        except OSError as exc:
            if sock is not None:
                sock.close()
            raise CaptureError(f"'{self._name}' のキャプチャを開始できません: {exc}") from exc

        sock.setblocking(False)  # 常にノンブロッキング。空のときだけ poll で待つ(recv の前に毎回 poll する、タイムアウト付きソケットの二重の syscall を避ける)
        self._poller = select.poll()
        self._poller.register(sock.fileno(), select.POLLIN)
        self._sock = sock
        self._program = program
        self._ifindex = info.index
        self._link_type = info.link_type
        self._delivered = self._kernel_seen = self._kernel_drops = 0

    def close(self) -> None:
        sock, self._sock = self._sock, None
        self._poller = None
        if sock is None:
            return
        try:
            self._accumulate_kernel_stats(sock)  # 閉じる前に最後の統計を取り込む
        except OSError:
            pass
        sock.close()

    def __enter__(self) -> AfPacketEngine:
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
        sock = self._sock
        if sock is None:
            raise CaptureError("open されていません")

        poller = self._poller
        try:
            try:
                data, ancdata, _msg_flags, address = sock.recvmsg(self._snaplen, _ANCILLARY_BUFSIZE)
            except BlockingIOError:  # キューが空: 待つ(待つ必要が無い負荷の高いときは、syscall は recvmsg の 1 回だけ)
                if not timeout or timeout <= 0 or poller is None:
                    return None
                if not poller.poll(timeout * 1000.0):
                    return None
                data, ancdata, _msg_flags, address = sock.recvmsg(self._snaplen, _ANCILLARY_BUFSIZE)
        except BlockingIOError:  # poll のあと別の誰かに取られた、などの稀な競合
            return None
        except OSError as exc:
            raise CaptureError(f"受信に失敗しました: {exc}") from exc
        ts_ns = time.time_ns()  # 受信直後に取る(Phase 1。SO_TIMESTAMPNS は後の改善課題)

        # address = (ifname, protocol, pkttype, hatype, hwaddr)
        self._delivered += 1
        return RawFrame(
            ts_ns=ts_ns,
            data=data,
            wire_len=wire_len_from_ancillary(ancdata, fallback=len(data)),
            cap_len=len(data),
            ifindex=self._ifindex,
            link_type=self._link_type,
            direction=direction_from_pkttype(address[2]),
            iface=self._name,
        )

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
        """取り付け済みの BPF 命令列(フィルタなし、または open 前は None)。"""
        return self._program

    @property
    def rcvbuf_bytes(self) -> int | None:
        """カーネルが実際に確保した受信バッファ(要求値の2倍前後になるのが Linux の仕様)。open 前は None。"""
        if self._sock is None:
            return None
        return self._sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)

    def _accumulate_kernel_stats(self, sock: socket.socket) -> None:
        # PACKET_STATISTICS は「読むとカーネル側のカウンタが 0 に戻る」ので、ここで累積する。
        packets, drops = _STATS.unpack(sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, _STATS.size))
        self._kernel_seen += packets
        self._kernel_drops += drops
