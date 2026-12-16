"""検知の結果(アラート)。検知器(detect)が作り、保存(storage)・API・UI が使う共通の形。

アラートは「疑わしいものを見つけた」という記録であって、断定ではない(誤検知はありうる)。
`details` には、判断の根拠(数・しきい値・見えた範囲)を入れる: 利用者が「なぜ出たか」を自分で確かめ、しきい値を調整できるように。

重大度(severity)と確信度(confidence)は別のもの:
  * 重大度 = 本当なら、どれだけ困るか。
  * 確信度 = その判断が、どれだけ条件のそろった根拠に基づくか(しきい値をどれだけ超えたか、など)。確率ではない。
    例: 重大度が高くても確信度が低い(ぎりぎりしきい値を超えただけ)ことも、その逆もある。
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


class Confidence(IntEnum):
    """確信度(確率ではなく、段階)。LOW: 条件をぎりぎり満たした / MEDIUM: 十分に満たした / HIGH: 大きく超えた、または一覧との完全な一致など。"""

    LOW = 1
    MEDIUM = 2
    HIGH = 3


def evidence(*, observed: float | int | None = None, threshold: float | int | None = None, unit: str | None = None,
             window_s: float | int | None = None, features: dict[str, Any] | None = None, baseline: float | int | None = None,
             sample: list[Any] | None = None, **extra: Any) -> dict[str, Any]:
    """根拠の標準の形(details の共通の項目)。None のものは入れない。検知器は、固有の項目を extra に足してよい。

      observed   実測値(しきい値と比べた数)    threshold  しきい値        unit  その単位("回"・"SYN/秒" など)
      window_s   数えた時間窓(秒)             baseline   普段の値(基準線があるとき)
      features   判断に使った特徴(名前 → 値。数・短い文字列だけ)   sample  例(短いものを数件。攻撃者が決めた文字列を含みうる)
    """
    out: dict[str, Any] = {}
    for k, v in (("observed", observed), ("threshold", threshold), ("unit", unit), ("window_s", window_s),
                 ("baseline", baseline), ("features", features), ("sample", sample)):
        if v is not None:
            out[k] = v
    out.update(extra)
    return out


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
    confidence: Confidence = Confidence.MEDIUM  # 確信度(重大度とは別)
    subject: str = ""  # 何について(ドメイン名・JA4 など、IP 以外の対象)。無ければ ""。重複の判定に使う

    @property
    def key(self) -> tuple[str, str, str, str, str]:
        """重複の判定(同じ相手・同じ対象に対する同じ種類の警告は、一定時間に 1 回だけ出す)に使う。"""
        return (self.detector, self.kind, self.src, self.dst, self.subject)

    def to_dict(self) -> dict[str, Any]:
        return {"ts_ns": self.ts_ns, "detector": self.detector, "kind": self.kind, "severity": int(self.severity),
                "severity_name": self.severity.name, "src": self.src, "dst": self.dst, "message": self.message,
                "details": self.details, "run_id": self.run_id,
                "confidence": int(self.confidence), "confidence_name": self.confidence.name, "subject": self.subject}
