"""core 側の IPC クライアント: agent への要求(control)と、フレームの受信(data)。

  AgentClient    control チャネルだけ。list_interfaces / start / stop / status。
  IpcFrameSource data チャネルでバッチを受信する FrameSource 実装(AgentClient を内部に持つ)。

使い方
    with IpcFrameSource(run_dir) as source:      # data → control の順に接続する
        source.start("eth0", snaplen=256, bpf_filter="tcp")
        while (batch := source.recv_batch(timeout=1.0)) is not None or running:
            ...
        source.stop()

core は特権を持たないので、agent の応答を信用しすぎない: 接続先の agent が root か自分自身の
uid で動いていることを SO_PEERCRED で確かめ(別の uid のプロセスがソケットのパスを乗っ取る
攻撃への備え)、応答は形式を厳密に検査する。
"""

from __future__ import annotations

import itertools
import os
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

from netsentinel.core.errors import AgentError, IpcError
from netsentinel.core.models import FrameBatch, FrameSourceStats
from netsentinel.ipc import control as ctl
from netsentinel.ipc.control import AgentInterface, AgentStatus, Command
from netsentinel.ipc.sockets import connect_seqpacket, peer_credentials
from netsentinel.ipc.wire import WireError, decode_batch

RECV_BUFFER_BYTES = 256 * 1024  # バッチ(最大 約130KiB)より大きく取る
DEFAULT_TIMEOUT_S = 5.0


def _verify_agent_identity(sock: socket.socket, expected_uids: frozenset[int], what: str) -> None:
    _pid, uid, _gid = peer_credentials(sock)
    if uid not in expected_uids:
        sock.close()
        raise IpcError(
            f"{what} の接続先が想定外のユーザー(uid={uid})で動いています。"
            f"想定: {sorted(expected_uids)}。ソケットを別のプロセスに乗っ取られていないか確認してください"
        )


def default_agent_uids() -> frozenset[int]:
    """agent として許容する uid。開発時は root(sudo で起動)か自分自身。専用ユーザーで動かすなら明示する。"""
    return frozenset({0, os.geteuid()})


class AgentClient:
    """control チャネルのクライアント。1要求ずつ同期的にやり取りする(スレッドセーフではない)。"""

    def __init__(
        self,
        control_path: Path,
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
        agent_uids: frozenset[int] | None = None,
    ) -> None:
        self._path = control_path
        self._timeout = timeout
        self._agent_uids = agent_uids or default_agent_uids()
        self._sock: socket.socket | None = None
        self._ids = itertools.count(1)

    def connect(self) -> None:
        if self._sock is not None:
            raise IpcError("すでに接続されています")
        sock = connect_seqpacket(self._path, self._timeout)
        _verify_agent_identity(sock, self._agent_uids, "control")
        self._sock = sock

    def close(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()

    def request(self, cmd: str, **args: Any) -> dict[str, Any]:
        """要求を送り、result を返す。agent が拒否したら AgentError(code で分岐できる)。"""
        sock = self._sock
        if sock is None:
            raise IpcError("control に接続されていません")
        req_id = next(self._ids)
        try:
            sock.send(ctl.encode_request(req_id, cmd, args))
            data = sock.recv(ctl.MAX_MESSAGE_BYTES + 1)
        except TimeoutError:
            raise IpcError(f"agent の応答がありません({self._timeout:g} 秒): {cmd}") from None
        except OSError as exc:
            raise IpcError(f"control 通信に失敗しました: {exc}") from exc
        if not data:
            raise IpcError("agent が control 接続を閉じました")
        response = ctl.decode_response(data)
        if response.id != req_id:
            raise IpcError(f"応答の id が一致しません(要求 {req_id}、応答 {response.id})")
        if not response.ok:
            raise AgentError(response.error_code or ctl.ErrorCode.INTERNAL, response.error_message or "")
        return response.result or {}

    # --- コマンド ---

    def ping(self) -> None:
        self.request(Command.PING)

    def list_interfaces(self) -> list[AgentInterface]:
        raw = self.request(Command.LIST_INTERFACES).get("interfaces")
        if not isinstance(raw, list):
            raise IpcError("list_interfaces の応答が不正です")
        return [ctl.interface_from_dict(item) for item in raw]

    def start(self, iface: str, *, snaplen: int | None = None, bpf_filter: str | None = None) -> dict[str, Any]:
        args: dict[str, Any] = {"iface": iface, "bpf_filter": bpf_filter}
        if snaplen is not None:
            args["snaplen"] = snaplen
        return self.request(Command.START, **args)

    def stop(self) -> AgentStatus:
        return AgentStatus.from_dict(self.request(Command.STOP))

    def status(self) -> AgentStatus:
        return AgentStatus.from_dict(self.request(Command.STATUS))

    def __enter__(self) -> AgentClient:
        self.connect()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


def _interface_name_resolver() -> Callable[[int], str]:
    """ifindex → 名前。同じ番号は何度も引かないようにキャッシュする(フレームごとに呼ばれるため)。"""
    cache: dict[int, str] = {}

    def resolve(ifindex: int) -> str:
        name = cache.get(ifindex)
        if name is None:
            try:
                name = socket.if_indextoname(ifindex)
            except OSError:  # すでに消えた IF など
                name = f"if{ifindex}"
            else:
                cache[ifindex] = name  # 消えた場合はキャッシュしない(番号が再利用されうる)
        return name

    return resolve


class IpcFrameSource:
    """agent から IPC でフレームを受け取る FrameSource 実装(+ agent の操作)。"""

    def __init__(
        self,
        run_dir: Path,
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
        agent_uids: frozenset[int] | None = None,
        iface_resolver: Callable[[int], str] | None = None,
    ) -> None:
        self._run_dir = Path(run_dir)
        self._timeout = timeout
        self._agent_uids = agent_uids or default_agent_uids()
        self._resolve = iface_resolver or _interface_name_resolver()
        self.control = AgentClient(self._run_dir / ctl.CONTROL_SOCKET, timeout=timeout,
                                   agent_uids=self._agent_uids)
        self._data: socket.socket | None = None
        self._buffer = bytearray(RECV_BUFFER_BYTES)
        self._reset_counters()

    # --- 接続 ---

    def connect(self) -> None:
        """data → control の順に接続する(start が data の接続を前提にしているため)。"""
        if self._data is not None:
            raise IpcError("すでに接続されています")
        sock = connect_seqpacket(self._run_dir / ctl.DATA_SOCKET, None)
        try:
            _verify_agent_identity(sock, self._agent_uids, "data")
            self._data = sock
            self.control.connect()
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        self.control.close()
        data, self._data = self._data, None
        if data is not None:
            data.close()

    def __enter__(self) -> IpcFrameSource:
        self.connect()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # --- agent の操作 ---

    def start(self, iface: str, *, snaplen: int | None = None, bpf_filter: str | None = None) -> dict[str, Any]:
        """キャプチャを開始する。前回の停止後に残っていたバッチは捨て、統計を 0 から数え直す。"""
        self._discard_pending()
        self._reset_counters()
        return self.control.start(iface, snaplen=snaplen, bpf_filter=bpf_filter)

    def stop(self) -> AgentStatus:
        """キャプチャを停止する。agent は停止前に送り切るので、残りのバッチは recv_batch で読み出せる。

        注意: 取りこぼしの最終値を載せた最終バッチは、data が詰まっていれば agent が最大 1 秒待って
        送る。そのため stop() 中も recv_batch を回し続ける(別スレッドで読む)のが正しい使い方で、
        読み手を止めたまま stop() すると、最終バッチが捨てられて最終値が届かない。
        """
        return self.control.stop()

    # --- FrameSource ---

    def recv_batch(self, timeout: float | None = None) -> FrameBatch | None:
        sock = self._data
        if sock is None:
            raise IpcError("data に接続されていません")
        sock.settimeout(timeout)
        try:
            size, _anc, flags, _addr = sock.recvmsg_into([self._buffer])
        except (TimeoutError, BlockingIOError):
            return None
        except OSError as exc:
            raise IpcError(f"data の受信に失敗しました: {exc}") from exc
        if size == 0:
            raise IpcError("agent が data 接続を閉じました")
        if flags & socket.MSG_TRUNC:
            raise IpcError(f"バッチが受信バッファ({RECV_BUFFER_BYTES} バイト)を超えました")
        try:
            batch = decode_batch(memoryview(self._buffer)[:size], iface_for=self._resolve)
        except WireError as exc:
            raise IpcError(f"バッチの形式が不正です: {exc}") from exc
        self._account(batch)
        return batch

    def stats(self) -> FrameSourceStats:
        return FrameSourceStats(
            batches=self._batches, frames=self._frames, kernel_drops=self._kernel_drops,
            agent_drops=self._agent_drops, lost_batches=self._lost_batches, seq_resets=self._seq_resets,
        )

    # --- 内部 ---

    def _reset_counters(self) -> None:
        self._batches = self._frames = 0
        self._kernel_drops = self._agent_drops = 0
        self._lost_batches = self._seq_resets = 0
        self._expected_seq = 0

    def _account(self, batch: FrameBatch) -> None:
        if batch.batch_seq > self._expected_seq:
            self._lost_batches += batch.batch_seq - self._expected_seq  # 飛んだ分は届かなかったバッチ
        elif batch.batch_seq < self._expected_seq:
            self._seq_resets += 1  # 逆戻り: agent の再起動など
        self._expected_seq = batch.batch_seq + 1
        self._batches += 1
        self._frames += len(batch.frames)
        self._kernel_drops = batch.kernel_drops
        self._agent_drops = batch.agent_drops

    def _discard_pending(self) -> int:
        """data に溜まっている古いバッチを読み捨てる。"""
        sock = self._data
        if sock is None:
            return 0
        discarded = 0
        sock.settimeout(0)
        try:
            while sock.recv(RECV_BUFFER_BYTES):
                discarded += 1
        except (BlockingIOError, TimeoutError):
            pass
        except OSError as exc:
            raise IpcError(f"data の受信に失敗しました: {exc}") from exc
        return discarded
