"""ネットワークインターフェース情報の共通データモデル。

列挙の実装(sysfs を読む処理)は capture/interfaces_list.py の責任。
UI・API・CLI など複数のレイヤーが使うので、型は core に置く。
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from netsentinel.core.models.raw_frame import LinkType


class OperState(StrEnum):
    """カーネルが報告する operstate(RFC 2863)。値は /sys/class/net/<if>/operstate の文字列そのまま。"""

    UNKNOWN = "unknown"  # lo や一部の仮想IF。「状態を報告しない」だけで「使えない」ではない
    NOTPRESENT = "notpresent"
    DOWN = "down"
    LOWERLAYERDOWN = "lowerlayerdown"
    TESTING = "testing"
    DORMANT = "dormant"
    UP = "up"

    @classmethod
    def parse(cls, text: str | None) -> OperState:
        """読めない値・未知の値は UNKNOWN に倒す(例外にしない)。"""
        if text is None:
            return cls.UNKNOWN
        try:
            return cls(text.strip().lower())
        except ValueError:
            return cls.UNKNOWN


@dataclass(frozen=True, slots=True)
class InterfaceInfo:
    """1つのネットワークインターフェースのスナップショット(取得時点の状態)。

    admin_up   : 管理者が UP にしているか(IFF_UP フラグ)。`ip link set up` の状態。
    operstate  : リンクの実際の状態。lo は admin_up なのに UNKNOWN になる。
                 そのため「使えるか」の判定には operstate ではなく admin_up を使う。
    is_virtual : /sys/devices/virtual 配下のデバイス(lo, veth, bridge, wireguard など)。
                 バスに繋がる実デバイスでないというだけで、WSL2 の eth0 のような
                 仮想NICは(カーネルから見ると virtio デバイスなので)False になる。
    link_type  : キャプチャ時のフレーム先頭の形式。対応していない種類は None。
    """

    name: str
    index: int
    admin_up: bool
    operstate: OperState
    mtu: int | None
    mac: str | None
    is_loopback: bool
    is_virtual: bool
    link_type: LinkType | None

    @property
    def capturable(self) -> bool:
        """キャプチャ対象にできるか。DOWN のIFや、フレーム形式が未対応のIFは対象外。

        リンクが切れている(operstate=down)だけのIFは対象にできる。
        繋がった瞬間から取り始められるほうが、監視ツールとして自然なため。
        """
        return self.admin_up and self.link_type is not None
