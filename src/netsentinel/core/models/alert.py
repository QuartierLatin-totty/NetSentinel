"""検知の結果(アラート)。検知器(detect)が作り、保存(storage)・API・UI が使う共通の形。

アラートは「疑わしいものを見つけた」という記録であって、断定ではない(誤検知はありうる)。
`details` には、判断の根拠(数・しきい値・見えた範囲)を入れる: 利用者が「なぜ出たか」を自分で確かめ、しきい値を調整できるように。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """重大度。LOW: 気に留める程度 / MEDIUM: 確認したほうがよい / HIGH: 被害が出ているか、その直前の可能性が高い。"""

    LOW = 1
    MEDIUM = 2
    HIGH = 3


@dataclass(frozen=True, slots=True)
class Alert:
    ts_ns: int  # 検知した(または、根拠になったパケット・フローの)時刻
    detector: str  # 検知器の名前("port_scan" など)
    kind: str  # 検知器の中の種類("vertical" / "horizontal" など。無ければ "")
    severity: Severity
    src: str  # 疑わしい側(攻撃元・感染が疑われる機器)の IP アドレス(文字列)。無ければ ""
    dst: str  # 相手・被害を受けている側。無ければ ""
    message: str  # 利用者向けの 1 行の説明
    details: dict[str, Any] = field(default_factory=dict)  # 根拠(JSON にできる値だけ)
    run_id: int = 0  # 保存時に決まる(0 = 未設定)

    @property
    def key(self) -> tuple[str, str, str, str]:
        """重複の判定(同じ相手に対する同じ種類の警告は、一定時間に 1 回だけ出す)に使う。"""
        return (self.detector, self.kind, self.src, self.dst)

    def to_dict(self) -> dict[str, Any]:
        return {"ts_ns": self.ts_ns, "detector": self.detector, "kind": self.kind, "severity": int(self.severity),
                "severity_name": self.severity.name, "src": self.src, "dst": self.dst, "message": self.message,
                "details": self.details, "run_id": self.run_id}
