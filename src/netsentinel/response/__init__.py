"""対応層(Response): 検知のアラートから「遮断の提案」を作り、承認・期限・上限・監査のもとで、特権を分けた responder に頼む。

* この層(core 側)は、nftables を直接は触らない。触るのは別プロセスの `netsentinel.responder`(CAP_NET_ADMIN だけを持つ)。
* 自動で遮断してよいのは **この機器を狙う / この機器が出している通信だけ**(専守防衛)。送信元を偽れる通信(SYN flood・DNS)に対しては、自動対応しない。
"""

from netsentinel.response.config import MODES, ResponseConfig, RuleConfig

__all__ = ["MODES", "ResponseConfig", "RuleConfig"]
