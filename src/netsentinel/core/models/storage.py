"""保存(DB)の入出力の型。保存先の実装(メモリ / SQLite / PostgreSQL)に依らない共通の形。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, NamedTuple

from netsentinel.core.models.stats import Counters


@dataclass(frozen=True, slots=True)
class RunInfo:
    """core の 1 回の起動(run)。フロー・イベントはどの run のものかを覚える。"""

    run_id: int
    started_ns: int
    ended_ns: int | None  # None: 実行中(または異常終了のまま)
    end_reason: str  # "" 実行中 / "stopped" / "source_error" / "unclean" など
    iface: str
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class HealthEvent:
    """健全性の変化の記録(新しい問題・レベルの変化・回復)。毎秒ではなく、変化したときだけ。"""

    ts_ns: int
    level: int  # HealthLevel の値(0 OK / 1 WARN / 2 CRITICAL)
    code: str
    message: str
    run_id: int = 0  # 保存時に決まる(0 = 未設定)


@dataclass(frozen=True, slots=True)
class TrafficRow:
    """1 分ぶんの通信量。start_s は分の開始(UNIX 秒、60 の倍数)。"""

    start_s: int
    counters: Counters


@dataclass(frozen=True, slots=True)
class FlowQuery:
    """フローの検索条件。None は「指定なし」。新しいもの(end_ns の降順)から limit 件。"""

    since_ns: int | None = None  # end_ns >= since_ns
    until_ns: int | None = None  # end_ns < until_ns
    addr: str | None = None  # client または server の IP アドレス(文字列)
    port: int | None = None  # client または server のポート
    proto: int | None = None
    run_id: int | None = None
    limit: int = 100

    def __post_init__(self) -> None:
        if not 1 <= self.limit <= 10_000:
            raise ValueError("limit は 1〜10000")
        if self.port is not None and not 0 <= self.port <= 65535:
            raise ValueError("port は 0〜65535")
        if self.proto is not None and not 0 <= self.proto <= 255:
            raise ValueError("proto は 0〜255")


PURGE_KINDS = ("flows", "traffic", "events", "alerts", "response", "history", "runs")


@dataclass(frozen=True, slots=True)
class StorageUsage:
    """保存先が使っている量(容量の方針が使う。DB の種類に依存しない)。"""

    used_bytes: int = 0  # データが占めている量(消せば減る)
    allocated_bytes: int = 0  # DB がディスクに確保している量(消しても減らないことがある)
    free_disk_bytes: int | None = None  # DB を置いたディスクの空き。分からなければ None


@dataclass(frozen=True, slots=True)
class StorageCounts:
    runs: int = 0
    flows: int = 0
    traffic_minutes: int = 0
    events: int = 0
    schema_version: int = 0
    alerts: int = 0
    actions: int = 0  # 対応(Step 14)の件数
    seen: int = 0  # 「初めて」の記録(Step 18)の件数
    host_hours: int = 0  # ホストごとの 1 時間の要約(Step 18)の件数
    tls: int = 0  # TLS クライアントの記録(Step 20。(ホスト, JA4, SNI, 宛先))の件数


# 「初めて」の記録の種類(Step 18〜21)。ja4: そのホストが使った JA4 / tls: そのホストの TLS を初めて見た時刻(JA4 の学習の起点)
# dnssrv: そのホストが問い合わせた外部の DNS サーバー / dns: そのホストの外部への DNS 問い合わせを初めて見た時刻(dnssrv の学習の起点)
SEEN_KINDS = ("host", "peer", "port", "name", "ja4", "tls", "dnssrv", "dns")


class SeenRow(NamedTuple):
    """「このホストが、この相手・ポート・名前を初めて見た時刻」の記録(Step 18)。kind は "host" / "peer" / "port" / "name"。"""

    host: str  # 内部ホストの IP アドレス(文字列)
    kind: str
    value: str  # peer: 相手の IP / port: "443/tcp" / name: ドメイン名 / host: ""
    first_ns: int
    last_ns: int


class TlsRow(NamedTuple):
    """(内部ホスト, JA4, SNI, 宛先)ごとの、初めて・最後に見た時刻と回数(Step 20)。接続ごとの行ではなく、この組み合わせごとに 1 行。"""

    host: str  # 内部ホストの IP アドレス(文字列)
    ja4: str
    sni: str  # エスケープ済み・小文字(無ければ "")
    dst: str  # 宛先の IP アドレス(文字列)
    first_ns: int
    last_ns: int
    count: int  # ClientHello を見た回数(再起動をまたいで積み上がる。上限は 2^32 - 1)


class HostHourRow(NamedTuple):
    """内部ホストの 1 時間の要約(基準線の材料。Step 18)。hour_s は、その時間の開始(UNIX 秒、3600 の倍数)。"""

    host: str
    hour_s: int
    ext_out: int  # 外部へ送ったバイト数(フローの c2s / s2c のうち、内部 → 外部の向き)
    peers: int  # 内部から接続した、違う外部アドレスの数(上限を超えたら「以上」)
