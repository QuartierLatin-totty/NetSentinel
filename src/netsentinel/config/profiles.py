"""設定のプロファイル(Step 23)。

何も書かない設定が「既定」。小型の機器(RAM の少ないミラーポート用の機器・古い PC)向けには、メモリの上限を決める値だけを
小さくした「小型」を用意する。検知器の種類・しきい値は変えない(検知の中身は同じで、**覚えておける量だけ**が小さい)。

小型は、`netsentinel config example --profile small` で出せる(これを `netsentinel.toml` の末尾に足すか、そのまま使う)。
`deploy/netsentinel-small.toml` は、ここの内容と同じ(テストで一致を確かめる)。値の根拠と測定は `docs/performance.md` 3.12。
"""

from __future__ import annotations

from netsentinel.config.loader import parse_config
from netsentinel.config.schema import AppConfig

PROFILES = ("default", "small")

SMALL_TOML = """\
# NetSentinel 小型プロファイル: 覚えておく量(メモリの上限)だけを小さくした設定。
# 検知器の種類としきい値は既定のまま。agent 側は起動引数 --ring-mb 8 にする(docs/performance.md 3.12)。
# 取りこぼしを避けたいときは、まず [service] queue_mb と [flow] max_flows を戻す(メモリは増える)。

[service]
queue_mb = 8                  # 解析待ちのフレームの上限(既定 16)

[flow]
max_flows = 20000             # 同時に追うフローの上限(既定 50000)
max_unanswered = 10000        # うち、応答のないもの(既定 25000)

[storage]
queue_max = 5000              # DB が止まっているときに溜める行数の上限(既定 20000)

[detect.history]
max_entries = 10000           # 「初めて」の記録(既定 50000)
max_per_host = 4000            # 1 台あたりの上限(既定 20000)

[detect.tls]
max_entries = 5000            # JA4 の記録(既定 20000)
"""


def profile_toml(name: str) -> str:
    """プロファイルの TOML(既定は空 = 何も書かない設定)。"""
    if name == "default":
        return ""
    if name == "small":
        return SMALL_TOML
    raise ValueError(f"不明なプロファイル: {name!r}({', '.join(PROFILES)})")


def profile_config(name: str) -> AppConfig:
    """プロファイルを適用した設定(測定・検査用)。"""
    return parse_config(profile_toml(name), source=f"<profile {name}>")
