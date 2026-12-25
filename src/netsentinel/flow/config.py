"""FlowTable の設定。時間はすべて「パケットの時刻」(ts_ns)で測る。壁時計には依存しない。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FlowConfig:
    # --- タイムアウト(秒) ---
    tcp_idle_timeout_s: float = 300.0  # 応答のある TCP フローが、無通信でこの時間続いたら出力する
    other_idle_timeout_s: float = 60.0  # 応答のある UDP / ICMP など
    unanswered_timeout_s: float = 30.0  # 応答が 1 つも無いフロー(SYN だけ、UDP の一方通行 …)。スキャンの記録を早く手放す
    closed_linger_s: float = 10.0  # FIN の交換 / RST の後、最後の ACK などを取りこぼさないための余韻
    active_timeout_s: float = 1800.0  # 長く続くフローを、この時間ごとに区切って出力する(フローは続く)
    sweep_interval_s: float = 1.0  # 期限切れの確認の間隔(パケット時刻で)
    # --- 上限(メモリ) ---
    max_flows: int = 50_000  # Step 23: 100,000 → 50,000(上限いっぱいで約 45 MB。1 台の機器のふつうの同時接続数は数千〜1 万本)
    max_unanswered: int = 25_000  # 応答の無いフローの上限。偽装 SYN / UDP flood で、成立した通信を追い出させないため
    # --- 観測の癖への対応 ---
    loopback_ifindexes: frozenset[int] = frozenset()  # lo など。1 つのパケットが IN と OUT の 2 回見えるので、IN 側を捨てる

    def __post_init__(self) -> None:
        for name in ("tcp_idle_timeout_s", "other_idle_timeout_s", "unanswered_timeout_s", "closed_linger_s",
                     "active_timeout_s", "sweep_interval_s"):
            if not getattr(self, name) > 0:
                raise ValueError(f"{name} は正の数にしてください")
        if self.max_flows < 1:
            raise ValueError("max_flows は 1 以上にしてください")
        if not 1 <= self.max_unanswered <= self.max_flows:
            raise ValueError("max_unanswered は 1 以上、max_flows 以下にしてください")
