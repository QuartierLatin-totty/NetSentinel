"""capture.interfaces_list のテスト。

単体テストは、実機と同じ構造の偽 sysfs(tmp_path 配下)を使うので、環境に依存しない。
最後の1件だけ実際の /sys を読むスモークテスト(Linux 以外では skip)。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from netsentinel.capture import interfaces_list as il
from netsentinel.capture.interfaces_list import get_interface, list_interfaces
from netsentinel.core.models import InterfaceInfo, LinkType, OperState


def make_iface(
    root: Path,
    name: str,
    *,
    arphrd: int | str = 1,
    flags: str | None = "0x1003",
    operstate: str | None = "up",
    mtu: str | None = "1500",
    address: str | None = "02:00:00:00:00:01",
    virtual: bool = False,
) -> None:
    """実機と同じく、実体は devices/ 配下に作り、class/net/<name> からシンボリックリンクする。"""
    parent = "virtual/net" if virtual else "pci0000:00/0000:00:08.0/virtio7/net"
    real = root / "devices" / parent / name
    real.mkdir(parents=True)
    for fname, value in {
        "type": str(arphrd),
        "flags": flags,
        "operstate": operstate,
        "mtu": mtu,
        "address": address,
    }.items():
        if value is not None:
            (real / fname).write_text(value + "\n")
    class_net = root / "class" / "net"
    class_net.mkdir(parents=True, exist_ok=True)
    (class_net / name).symlink_to(real)


def names(*pairs: tuple[int, str]):
    return lambda: list(pairs)


# --- 実機で確認した代表的なインターフェース ------------------------------------------


def test_loopback_is_capturable_even_though_operstate_is_unknown(tmp_path: Path) -> None:
    """lo は operstate=unknown だが IFF_UP は立っている。「使えない」と誤判定しないこと。"""
    make_iface(tmp_path, "lo", arphrd=772, flags="0x9", operstate="unknown",
               mtu="65536", address="00:00:00:00:00:00", virtual=True)
    info = get_interface("lo", sysfs_root=tmp_path, name_index=names((1, "lo")))
    assert info is not None
    assert info.operstate is OperState.UNKNOWN
    assert info.admin_up is True
    assert info.is_loopback is True
    assert info.is_virtual is True
    assert info.mtu == 65536
    assert info.link_type is LinkType.ETHERNET  # lo のフレームは MAC ゼロの Ethernet ヘッダ付き
    assert info.capturable is True


def test_ethernet_up(tmp_path: Path) -> None:
    make_iface(tmp_path, "eth0", mtu="1400", address="02:fc:00:00:00:01")
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((2, "eth0")))
    assert info == InterfaceInfo(
        name="eth0", index=2, admin_up=True, operstate=OperState.UP, mtu=1400,
        mac="02:fc:00:00:00:01", is_loopback=False, is_virtual=False,
        link_type=LinkType.ETHERNET,
    )
    assert info.capturable


def test_admin_down_interface_is_not_capturable(tmp_path: Path) -> None:
    make_iface(tmp_path, "ifb0", flags="0x82", operstate="down", virtual=True)
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((3, "ifb0")))
    assert info.admin_up is False
    assert info.operstate is OperState.DOWN
    assert info.capturable is False


def test_link_down_but_admin_up_is_still_capturable(tmp_path: Path) -> None:
    """ケーブルが抜けているだけの IF は、繋がった瞬間から取れるように対象にする。"""
    make_iface(tmp_path, "enp3s0", flags="0x1003", operstate="down")
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((2, "enp3s0")))
    assert info.operstate is OperState.DOWN
    assert info.capturable is True


@pytest.mark.parametrize("arphrd", [65534, 519])  # ARPHRD_NONE (WireGuard/tun), ARPHRD_RAWIP
def test_ip_only_interfaces_use_raw_ip(tmp_path: Path, arphrd: int) -> None:
    make_iface(tmp_path, "wg0", arphrd=arphrd, flags="0x80c1", operstate="unknown",
               address=None, virtual=True)
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((5, "wg0")))
    assert info.link_type is LinkType.RAW_IP
    assert info.mac is None
    assert info.capturable


def test_unsupported_link_type_is_not_capturable(tmp_path: Path) -> None:
    make_iface(tmp_path, "ib0", arphrd=32)  # ARPHRD_INFINIBAND: 未対応
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((7, "ib0")))
    assert info.link_type is None
    assert info.capturable is False


# --- 壊れた・欠けた入力でも例外にしない ----------------------------------------------


def test_missing_attribute_files_give_unknown_values(tmp_path: Path) -> None:
    make_iface(tmp_path, "x0", flags=None, operstate=None, mtu=None, address=None)
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((9, "x0")))
    assert (info.admin_up, info.operstate, info.mtu, info.mac) == (False, OperState.UNKNOWN, None, None)
    assert info.capturable is False


@pytest.mark.parametrize("bad", ["", "abc", "12x", "-"])
def test_garbage_numbers_become_none(tmp_path: Path, bad: str) -> None:
    make_iface(tmp_path, "x0", mtu=bad, flags=bad)
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((9, "x0")))
    assert info.mtu is None
    assert info.admin_up is False


def test_unknown_operstate_string_becomes_unknown(tmp_path: Path) -> None:
    make_iface(tmp_path, "x0", operstate="some-future-state")
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((9, "x0")))
    assert info.operstate is OperState.UNKNOWN


def test_interface_vanished_after_enumeration(tmp_path: Path) -> None:
    """if_nameindex に出た直後に消えた IF(sysfs に実体がない)。落ちずに「使えない」で返す。"""
    (tmp_path / "class" / "net").mkdir(parents=True)
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((4, "gone0")))
    assert info.name == "gone0"
    assert (info.admin_up, info.mtu, info.link_type, info.is_virtual) == (False, None, None, False)
    assert info.capturable is False


def test_dangling_symlink_is_not_virtual(tmp_path: Path) -> None:
    class_net = tmp_path / "class" / "net"
    class_net.mkdir(parents=True)
    (class_net / "dangling0").symlink_to(tmp_path / "devices" / "virtual" / "net" / "dangling0")
    (info,) = list_interfaces(sysfs_root=tmp_path, name_index=names((4, "dangling0")))
    assert info.is_virtual is False


@pytest.mark.parametrize("evil", ["../etc", "a/b", "..", ".", "", "x\0y"])
def test_unsafe_names_are_ignored(tmp_path: Path, evil: str) -> None:
    make_iface(tmp_path, "eth0")
    result = list_interfaces(sysfs_root=tmp_path, name_index=names((1, evil), (2, "eth0")))
    assert [i.name for i in result] == ["eth0"]


# --- 並び順・検索 ------------------------------------------------------------------


def test_results_sorted_by_ifindex(tmp_path: Path) -> None:
    for n in ("b0", "a0", "c0"):
        make_iface(tmp_path, n)
    result = list_interfaces(
        sysfs_root=tmp_path, name_index=names((30, "c0"), (10, "a0"), (20, "b0"))
    )
    assert [i.index for i in result] == [10, 20, 30]


def test_get_interface_not_found_returns_none(tmp_path: Path) -> None:
    make_iface(tmp_path, "eth0")
    assert get_interface("nope", sysfs_root=tmp_path, name_index=names((1, "eth0"))) is None


def test_non_interface_files_in_class_net_are_ignored(tmp_path: Path) -> None:
    """/sys/class/net/bonding_masters のようなファイルは、if_nameindex を使うので混ざらない。"""
    make_iface(tmp_path, "eth0")
    (tmp_path / "class" / "net" / "bonding_masters").write_text("")
    assert [i.name for i in list_interfaces(sysfs_root=tmp_path, name_index=names((1, "eth0")))] == ["eth0"]


def test_empty_system(tmp_path: Path) -> None:
    assert list_interfaces(sysfs_root=tmp_path, name_index=names()) == []


def test_operstate_parse_is_case_and_whitespace_tolerant() -> None:
    assert OperState.parse(" UP\n") is OperState.UP
    assert OperState.parse(None) is OperState.UNKNOWN


def test_every_mapped_arphrd_is_a_known_link_type() -> None:
    assert set(il._LINK_TYPE_BY_ARPHRD.values()) <= set(LinkType)


# --- 実機スモークテスト --------------------------------------------------------------


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or not Path("/sys/class/net/lo").exists(),
    reason="Linux の /sys/class/net が必要",
)
def test_real_system_has_capturable_loopback() -> None:
    interfaces = list_interfaces()
    lo = next((i for i in interfaces if i.is_loopback), None)
    assert lo is not None, "lo が見つからない"
    assert lo.name == "lo" and lo.capturable and lo.is_virtual
    assert len({i.index for i in interfaces}) == len(interfaces)  # ifindex は一意
