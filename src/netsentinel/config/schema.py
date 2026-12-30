"""設定の型(すべて不変)。既定値だけで動く(設定ファイルは「変えたいところだけ」書く)。

flow / stats / health は、各レイヤー自身の設定クラス(FlowConfig / StatsConfig / HealthConfig)をそのまま使う
(値の意味と範囲の検査が 1 か所に保たれ、設定ファイルとコードの間でずれない)。
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

from netsentinel.core.users import resolve_user_uids
from netsentinel.detect import DetectConfig
from netsentinel.flow import FlowConfig
from netsentinel.response.config import ResponseConfig
from netsentinel.stats import HealthConfig, StatsConfig

LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
LOG_FORMATS = ("text", "json")
BACKENDS = ("none", "memory", "sqlite", "postgres")
DEFAULT_RUN_DIR = Path("/run/netsentinel")
# 監視(run / live)が agent に頼む 1 フレームあたりの取得バイト数。DNS の長い名前・TLS ClientHello などを解析するのに必要。
# 256 では長い DNS 名が切れて検知が漏れる(Step 15)。agent の既定(256)は、ヘッダ中心の記録(pcaptool record)のためにそのまま。
MONITOR_SNAPLEN = 2048


@dataclass(frozen=True, slots=True)
class AgentSection:
    """agent(特権プロセス)への接続。agent 自身の設定(許可する IF など)は、攻撃面を小さくするため設定ファイルではなく
    起動引数(systemd のユニット)にある。ここは core 側が「どの agent に、何を頼むか」。"""

    run_dir: Path = DEFAULT_RUN_DIR
    uids: tuple[int, ...] = ()  # agent として許容する uid(uids と users の両方が空 = root と自分自身)
    users: tuple[str, ...] = ()  # 同じことをユーザー名で指定する(起動時に uid を調べる)。uids と併用したら両方を許す
    iface: str = ""  # 監視するインターフェース(run では必須)
    snaplen: int | None = MONITOR_SNAPLEN  # None = agent の既定(256。長い DNS 名などが切れる)
    bpf_filter: str | None = None
    loopback_interfaces: tuple[str, ...] = ()  # IN 側の複製を数えない IF 名(iface が lo なら自動)
    reconnect_initial_s: float = 0.5
    reconnect_max_s: float = 30.0
    reconnect_factor: float = 2.0
    give_up_after_s: float = 0.0  # 0 = あきらめない(agent が戻るまで再接続を続ける)

    def __post_init__(self) -> None:
        if self.snaplen is not None and not 64 <= self.snaplen <= 65535:
            raise ValueError("snaplen は 64〜65535 にしてください")
        if any(u < 0 for u in self.uids):
            raise ValueError("uids は 0 以上にしてください")
        if any(not u for u in self.users):
            raise ValueError("users に空の名前は指定できません")
        if not 0 < self.reconnect_initial_s <= self.reconnect_max_s:
            raise ValueError("0 < reconnect_initial_s <= reconnect_max_s にしてください")
        if self.reconnect_factor < 1:
            raise ValueError("reconnect_factor は 1 以上にしてください")
        if self.give_up_after_s < 0:
            raise ValueError("give_up_after_s は 0 以上にしてください")

    def trusted_uids(self) -> frozenset[int] | None:
        """agent として信用する uid。指定がなければ None(接続側の既定 = root と自分自身)。

        無いユーザー名があれば ValueError。読み込み時ではなく使うときに調べる(設定の例は、ユーザーの無い機器でも読める)。
        """
        return frozenset(self.uids) | resolve_user_uids(self.users) or None


@dataclass(frozen=True, slots=True)
class LoggingSection:
    level: str = "INFO"
    format: str = "text"  # "text" | "json"(1 行 1 JSON。ログ基盤向け)
    file: str = ""  # 空 = 標準エラーだけ(systemd なら journal へ)。指定すると回転ファイルにも書く(0600)
    max_bytes: int = 10 * 1024 * 1024
    backups: int = 5
    stats_interval_s: float = 60.0  # 稼働中の要約を INFO で出す間隔(0 = 出さない)

    def __post_init__(self) -> None:
        if self.level not in LOG_LEVELS:
            raise ValueError(f"level は {LOG_LEVELS} のいずれかにしてください")
        if self.format not in LOG_FORMATS:
            raise ValueError(f"format は {LOG_FORMATS} のいずれかにしてください")
        if self.max_bytes < 1024 or self.backups < 0:
            raise ValueError("max_bytes は 1024 以上、backups は 0 以上にしてください")
        if self.stats_interval_s < 0:
            raise ValueError("stats_interval_s は 0 以上にしてください")


@dataclass(frozen=True, slots=True)
class RetentionSection:
    """保存期間(日)と容量の上限。期間より古いものを定期的に削除し、容量の上限に近づいたら古いものから削除する。0 = 削除しない。"""

    flows_days: float = 30.0
    traffic_days: float = 365.0  # 1 分バケット(小さいので長く持てる)
    events_days: float = 180.0  # 健全性イベント(「いつ見えていなかったか」の記録)
    alerts_days: float = 90.0  # 検知のアラート(LAN のほかの人の通信先が含まれうるので、長くは持たない)
    response_days: float = 365.0  # 対応(遮断)の記録と監査
    history_days: float = 30.0  # 「初めて」の記録と、ホストごとの 1 時間の要約(基準線の材料)。宛先の名前(SNI・ドメイン)を含む
    max_size_mb: int = 2048  # 保存するデータの上限(MB)。DB の種類に依らない。0 = 上限なし
    min_free_mb: int = 512  # DB を置いたディスクの空きがこれを切ったら警告(SQLite のみ)。0 = 調べない

    def __post_init__(self) -> None:
        if min(self.flows_days, self.traffic_days, self.events_days, self.alerts_days, self.response_days, self.history_days) < 0:
            raise ValueError("保存期間は 0 以上にしてください(0 = 削除しない)")
        if self.max_size_mb != 0 and self.max_size_mb < 64:
            raise ValueError("max_size_mb は 0(上限なし)か 64 以上にしてください")
        if self.min_free_mb < 0:
            raise ValueError("min_free_mb は 0 以上にしてください(0 = 調べない)")


@dataclass(frozen=True, slots=True)
class StorageSection:
    # 出荷時の設定ファイル(config init・deploy/netsentinel.toml)は sqlite。設定ファイルなしの起動は、保存しない
    # (/var/lib/netsentinel の権限が無いユーザーでも、すぐ動かして確かめられるように)
    backend: str = "none"  # none | memory | sqlite | postgres
    path: str = "/var/lib/netsentinel/netsentinel.db"  # sqlite のファイル
    dsn_env: str = "NETSENTINEL_DSN"  # postgres の接続文字列を入れておく環境変数
    dsn_file: str = ""  # 環境変数の代わりに、接続文字列を書いたファイル(0600 以下の権限が必須)
    store_flows: bool = True
    store_traffic: bool = True
    store_events: bool = True
    store_alerts: bool = True
    store_history: bool = True  # 「初めて」の記録と 1 時間の要約(基準線の材料)を保存する(再起動をまたいで「初めて」「普段」を覚える)
    flush_interval_s: float = 2.0
    batch_size: int = 500
    queue_max: int = 20_000  # DB が遅い/止まっているときに溜める上限(超えたら新しいものを捨てて数える)
    purge_interval_s: float = 3600.0
    purge_batch: int = 5000  # 1 回の DELETE で消す行数の上限(長いロックを避ける)
    traffic_grace_s: float = 120.0  # 1 分バケットを、終わってからこの秒数後に確定して保存する(遅れて来るパケットを待つ)
    retention: RetentionSection = field(default_factory=RetentionSection)

    def __post_init__(self) -> None:
        if self.backend not in BACKENDS:
            raise ValueError(f"backend は {BACKENDS} のいずれかにしてください")
        if self.flush_interval_s <= 0 or self.purge_interval_s <= 0:
            raise ValueError("flush_interval_s / purge_interval_s は正の数にしてください")
        if self.batch_size < 1 or self.queue_max < self.batch_size or self.purge_batch < 1:
            raise ValueError("batch_size >= 1、queue_max >= batch_size、purge_batch >= 1 にしてください")
        if self.traffic_grace_s < 0:
            raise ValueError("traffic_grace_s は 0 以上にしてください")


@dataclass(frozen=True, slots=True)
class ServiceSection:
    tick_interval_s: float = 1.0  # 時計を進め、健全性を判定する間隔
    shutdown_timeout_s: float = 15.0  # 停止処理(残りの保存を含む)を待つ上限
    notify_systemd: bool = True  # NOTIFY_SOCKET があれば READY / WATCHDOG を送る
    queue_mb: int = 16  # agent から受け取ったフレームを、解析を待つあいだ溜めておく量の上限(MiB)。超えたぶんは捨てて数える(Step 23)

    def __post_init__(self) -> None:
        if self.tick_interval_s <= 0 or self.shutdown_timeout_s <= 0:
            raise ValueError("tick_interval_s / shutdown_timeout_s は正の数にしてください")
        if not 1 <= self.queue_mb <= 1024:
            raise ValueError("queue_mb は 1〜1024 にしてください")


_ORIGIN_RE = re.compile(r"https?://[a-z0-9.\-]+(:\d{1,5})?|https?://\[[0-9a-f:]+\](:\d{1,5})?")


def is_loopback_address(host: str) -> bool:
    """ループバックの IP アドレス(文字列)か。"localhost" のような名前は、解決結果が曖昧なので受け付けない。"""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback and getattr(ip, "ipv4_mapped", None) is None


@dataclass(frozen=True, slots=True)
class ApiSection:
    """API + WebSocket(読み取り専用)。**既定では無効**。有効にする場合も、ループバック(自分自身)でしか待ち受けない。

    LAN の別の機器から見たいときは、この API を公開せず、SSH のポート転送(ssh -L)を使う(TLS を持たないため)。
    """

    enabled: bool = False
    ui: bool = True  # ダッシュボード(ブラウザ用のページ)も配る。API だけ使うなら false
    host: str = "127.0.0.1"  # ループバックの IP アドレスだけ(127.0.0.0/8 または ::1)
    port: int = 8765  # 0 = 空いている番号(試験用)
    token_env: str = "NETSENTINEL_API_TOKEN"  # トークンを入れた環境変数
    token_file: str = ""  # または、トークンを書いたファイル(0600 以下が必須)
    allowed_origins: tuple[str, ...] = ()  # 既定(自分自身の http://127.0.0.1:<port> と http://localhost:<port>)に加えて許す Origin
    max_connections: int = 32  # 同時接続の上限(WebSocket を含む)
    max_ws_clients: int = 8  # WebSocket の同時接続の上限
    request_timeout_s: float = 10.0  # リクエストの読み取りの上限(遅い攻撃への備え)
    ws_send_timeout_s: float = 5.0  # WebSocket の送信がこれだけ詰まったクライアントは切る
    ws_auth_timeout_s: float = 5.0  # WebSocket に接続してから、認証を済ませるまでの猶予
    ws_idle_timeout_s: float = 60.0  # クライアントから何も届かない(ping への pong も無い)ときに切る

    def __post_init__(self) -> None:
        if not is_loopback_address(self.host):
            raise ValueError(f"host はループバックの IP アドレス(127.0.0.1 や ::1)だけです(得た値: {self.host!r})。"
                             "別の機器から見るときは SSH のポート転送を使ってください")
        if not 0 <= self.port <= 65535:
            raise ValueError("port は 0〜65535 にしてください")
        for origin in self.allowed_origins:
            if not _ORIGIN_RE.fullmatch(origin):
                raise ValueError(f"allowed_origins は http(s)://ホスト[:ポート] の形(小文字、パス・'*' なし)にしてください: {origin!r}")
        if self.max_connections < 1 or self.max_ws_clients < 1 or self.max_ws_clients > self.max_connections:
            raise ValueError("max_connections >= 1、1 <= max_ws_clients <= max_connections にしてください")
        if min(self.request_timeout_s, self.ws_send_timeout_s, self.ws_auth_timeout_s, self.ws_idle_timeout_s) <= 0:
            raise ValueError("各タイムアウトは正の数にしてください")
        if not self.token_env and not self.token_file:
            raise ValueError("token_env か token_file のどちらかが必要です")


@dataclass(frozen=True, slots=True)
class AppConfig:
    agent: AgentSection = field(default_factory=AgentSection)
    logging: LoggingSection = field(default_factory=LoggingSection)
    service: ServiceSection = field(default_factory=ServiceSection)
    storage: StorageSection = field(default_factory=StorageSection)
    flow: FlowConfig = field(default_factory=FlowConfig)
    stats: StatsConfig = field(default_factory=StatsConfig)
    health: HealthConfig = field(default_factory=HealthConfig)
    api: ApiSection = field(default_factory=ApiSection)
    detect: DetectConfig = field(default_factory=DetectConfig)
    response: ResponseConfig = field(default_factory=ResponseConfig)

    def __post_init__(self) -> None:
        if self.response.mode in ("approve", "auto") and self.storage.backend in ("none", "memory"):
            raise ValueError(f"[response] mode = {self.response.mode!r} には、保存先(storage.backend = sqlite か postgres)が必要です"
                             "(承認の記録と監査を残し、CLI から承認するため)。まずは mode = \"dry_run\" で提案の中身を確かめてください")
