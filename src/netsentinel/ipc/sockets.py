"""AF_UNIX ソケットの補助: リスナー作成、接続、接続相手の認証(SO_PEERCRED)。

SO_PEERCRED は、接続してきたプロセスの uid/gid/pid を「カーネルが」教えてくれる仕組み。
プロセス自身は偽れない。ファイルのパーミッションに加えて、これで二重に接続元を確かめる。
"""

from __future__ import annotations

import errno
import os
import socket
import stat
import struct
from pathlib import Path

from netsentinel.core.errors import IpcError

_UCRED = struct.Struct("iII")  # struct ucred { pid_t pid; uid_t uid; gid_t gid; }


def peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    """(pid, uid, gid)。接続相手のもの。"""
    pid, uid, gid = _UCRED.unpack(
        sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
    )
    return pid, uid, gid


def bind_listener(
    path: Path,
    *,
    owner_uid: int | None = None,
    owner_gid: int | None = None,
    mode: int = 0o660,
    backlog: int = 4,
) -> socket.socket:
    """SOCK_SEQPACKET の待ち受けソケットを作る。

    * 親ディレクトリは無ければ 0o750 で作る(所有者の指定があれば chown)。
    * 前回異常終了したときのゴミ(接続できないソケットファイル)は消し、
      別の agent が動いている(接続できる)場合はエラーにする。
    * bind 中だけ umask を絞り、作成直後の一瞬も他人に開かれないようにする。
    """
    path = Path(path)
    parent = path.parent
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o750)
        _chown(parent, owner_uid, owner_gid)
    _remove_stale_socket(path)

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    old_umask = os.umask(0o177)
    try:
        sock.bind(str(path))
    except OSError as exc:
        sock.close()
        hint = "(パスが長すぎます。AF_UNIX のパスは 107 文字まで)" if _too_long(exc) else ""
        raise IpcError(f"ソケットを作成できません: {path}: {exc}{hint}") from exc
    finally:
        os.umask(old_umask)
    try:
        os.chmod(path, mode)
        _chown(path, owner_uid, owner_gid)
        sock.listen(backlog)
    except OSError as exc:
        sock.close()
        raise IpcError(f"ソケットの設定に失敗しました: {path}: {exc}") from exc
    return sock


def connect_seqpacket(path: Path, timeout: float | None) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    sock.settimeout(timeout)
    try:
        sock.connect(str(path))
    except OSError as exc:
        sock.close()
        raise IpcError(f"agent に接続できません(agent は起動していますか?): {path}: {exc}") from exc
    return sock


def _chown(path: Path, uid: int | None, gid: int | None) -> None:
    if uid is None and gid is None:
        return
    os.chown(path, -1 if uid is None else uid, -1 if gid is None else gid)


def _too_long(exc: OSError) -> bool:
    return exc.errno == errno.ENAMETOOLONG or "too long" in str(exc)


def _remove_stale_socket(path: Path) -> None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(mode):
        raise IpcError(f"ソケットではないファイルが既に存在します: {path}")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    probe.settimeout(1.0)
    try:
        probe.connect(str(path))
    except (ConnectionRefusedError, FileNotFoundError):
        path.unlink(missing_ok=True)  # 持ち主のいないゴミ
    except OSError as exc:
        raise IpcError(f"既存のソケットの状態を確認できません: {path}: {exc}") from exc
    else:
        raise IpcError(f"別の agent がすでに動いています: {path}")
    finally:
        probe.close()
