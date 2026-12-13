"""ネットワークインターフェースの列挙(特権不要)。

情報源
  名前と ifindex : socket.if_nameindex()(カーネルに直接問い合わせる)
  それ以外       : /sys/class/net/<name>/ 配下のファイル

/sys/class/net を listdir せず if_nameindex を使うのは、そこに bonding_masters のような
「インターフェースではないファイル」が混ざることがあるため。

テスト用に、sysfs の場所と名前一覧の取得関数は引数で差し替えられる。
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from pathlib import Path

from netsentinel.core.models import InterfaceInfo, LinkType, OperState

# include/uapi/linux/if_arp.h の ARPHRD_*(/sys/class/net/<if>/type の値)
ARPHRD_ETHER = 1
ARPHRD_LOOPBACK = 772
ARPHRD_RAWIP = 519
ARPHRD_NONE = 0xFFFE  # WireGuard, tun など。L2 ヘッダなしで IP パケットがそのまま流れる

# include/uapi/linux/if.h の IFF_UP
IFF_UP = 0x1

# AF_PACKET(SOCK_RAW)で受け取るフレーム先頭の形式。
# lo は ARPHRD_LOOPBACK だが、実際には MAC がゼロの Ethernet ヘッダ付きで届く。
# 新しい種類に対応するときは、ここに1行足す(PPP, GRE など)。
_LINK_TYPE_BY_ARPHRD: dict[int, LinkType] = {
    ARPHRD_ETHER: LinkType.ETHERNET,
    ARPHRD_LOOPBACK: LinkType.ETHERNET,
    ARPHRD_NONE: LinkType.RAW_IP,
    ARPHRD_RAWIP: LinkType.RAW_IP,
}

DEFAULT_SYSFS = Path("/sys")

NameIndexFn = Callable[[], list[tuple[int, str]]]


def list_interfaces(
    *,
    sysfs_root: Path = DEFAULT_SYSFS,
    name_index: NameIndexFn = socket.if_nameindex,
) -> list[InterfaceInfo]:
    """全インターフェースを ifindex 順で返す。個々の属性が読めなくても例外にしない。"""
    result = [
        read_interface(name, index, sysfs_root=sysfs_root)
        for index, name in name_index()
        if _is_safe_name(name)
    ]
    return sorted(result, key=lambda i: i.index)


def get_interface(
    name: str,
    *,
    sysfs_root: Path = DEFAULT_SYSFS,
    name_index: NameIndexFn = socket.if_nameindex,
) -> InterfaceInfo | None:
    """名前でインターフェースを1つ探す。なければ None。"""
    for info in list_interfaces(sysfs_root=sysfs_root, name_index=name_index):
        if info.name == name:
            return info
    return None


def read_interface(name: str, index: int, *, sysfs_root: Path = DEFAULT_SYSFS) -> InterfaceInfo:
    """sysfs から1つのインターフェースの情報を組み立てる。

    列挙の途中でインターフェースが消える(USB NIC を抜く、veth が消える)ことは普通に起こる。
    ファイルが読めない属性は「不明」の値(None / False / UNKNOWN)にして返す。
    """
    net_dir = sysfs_root / "class" / "net" / name

    flags = _read_int(net_dir / "flags", base=16)
    arphrd = _read_int(net_dir / "type")

    return InterfaceInfo(
        name=name,
        index=index,
        admin_up=flags is not None and bool(flags & IFF_UP),
        operstate=OperState.parse(_read_text(net_dir / "operstate")),
        mtu=_read_int(net_dir / "mtu"),
        mac=_read_text(net_dir / "address"),
        is_loopback=arphrd == ARPHRD_LOOPBACK,
        is_virtual=_is_virtual(net_dir, sysfs_root),
        link_type=_LINK_TYPE_BY_ARPHRD.get(arphrd) if arphrd is not None else None,
    )


# --- 内部ヘルパー ---------------------------------------------------------------


def _is_safe_name(name: str) -> bool:
    """パスの組み立てに使う前の防御。カーネルは '/' を含む名前を許さないが、念のため確認する。"""
    return bool(name) and "/" not in name and name not in (".", "..") and "\0" not in name


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):  # 消えた(ENOENT/ENODEV)、読めない(EINVAL)など
        return None


def _read_int(path: Path, *, base: int = 10) -> int | None:
    text = _read_text(path)
    if text is None:
        return None
    try:
        return int(text, base)  # base=16 のとき "0x1003" も受け付ける
    except ValueError:
        return None


def _is_virtual(net_dir: Path, sysfs_root: Path) -> bool:
    """class/net/<name> の実体が /sys/devices/virtual 配下にあるか。"""
    try:
        real = net_dir.resolve(strict=True)
        relative = real.relative_to((sysfs_root / "devices").resolve())
    except (OSError, ValueError):  # 消えた、または devices の外を指している
        return False
    return relative.parts[:1] == ("virtual",)


# --- 動作確認用の簡易表示: python -m netsentinel.capture.interfaces_list -------------


def main() -> None:
    print(f"{'IDX':>3}  {'NAME':<12} {'ADMIN':<5} {'OPERSTATE':<10} {'MTU':>6}  "
          f"{'LINK':<8} {'VIRT':<4} {'CAPTURABLE':<10} MAC")
    for i in list_interfaces():
        print(
            f"{i.index:>3}  {i.name:<12} {'up' if i.admin_up else 'down':<5} "
            f"{i.operstate.value:<10} {i.mtu if i.mtu is not None else '-':>6}  "
            f"{i.link_type.name if i.link_type else '-':<8} {'yes' if i.is_virtual else 'no':<4} "
            f"{'yes' if i.capturable else 'no':<10} {i.mac or '-'}"
        )


if __name__ == "__main__":
    main()
