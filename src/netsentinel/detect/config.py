"""検知の設定(すべて不変・検査つき)。既定値は「家庭の LAN で誤検知が出にくい」側に倒してある(見逃しより、毎日の誤警報で
アラートを見なくなることのほうが、監視としては危険)。実際の通信で調整するには `netsentinel detect pcap`(docs/detect.md)。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


def _check_nets(name: str, items: tuple[str, ...]) -> None:
    for item in items:
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(f"{name} に IP アドレス / CIDR として読めない値があります: {item!r}") from exc


def _positive(**values: float) -> None:
    for k, v in values.items():
        if v <= 0:
            raise ValueError(f"{k} は正の数にしてください")


@dataclass(frozen=True, slots=True)
class AggregateConfig:
    """特徴の集計(FeatureAggregator): 内部ホストごとの、10 秒ごとの通信量・接続の試行・相手の数。上限つき(メモリは入力に比例して増えない)。

    1 ホストあたりの最大: slots × slot_s 秒ぶんを覚える。相手・ポートの種類は、1 つの区間で max_distinct まで、全体で max_set_entries 個まで
    (超えたら数えるのをやめ、「以上」として扱う)。ホストは max_hosts まで(超えた分は数えない)。
    """

    slot_s: int = 10
    slots: int = 60
    max_hosts: int = 1024
    max_distinct: int = 256
    max_set_entries: int = 100_000

    def __post_init__(self) -> None:
        if min(self.slot_s, self.slots, self.max_hosts, self.max_distinct, self.max_set_entries) < 1:
            raise ValueError("AggregateConfig の値はすべて 1 以上にしてください")


@dataclass(frozen=True, slots=True)
class PortScanConfig:
    """ポートスキャン: 1 つの送信元が、短い時間に、応答の無い(または、すぐ切られた)接続を、たくさんの違うポート / 相手に試す。

    vertical: 同じ相手の、違うポートを min_ports 個以上。horizontal: 同じポートを、違う相手 min_hosts 台以上に。
    (BitTorrent のように「違う相手の違うポート」へ試す通信は、どちらにも当たらない。)
    """

    enabled: bool = True
    window_s: float = 60.0
    min_ports: int = 15
    min_hosts: int = 15
    max_sources: int = 10_000  # 同時に追跡する送信元の上限(送信元を偽って増やされても、メモリは増えない)
    max_events_per_source: int = 4096
    ignore_ports: tuple[int, ...] = ()  # 数えない相手側ポート
    cooldown_s: float = 600.0

    def __post_init__(self) -> None:
        _positive(window_s=self.window_s, cooldown_s=self.cooldown_s)
        if self.min_ports < 2 or self.min_hosts < 2:
            raise ValueError("min_ports / min_hosts は 2 以上にしてください")
        if self.max_sources < 1 or self.max_events_per_source < max(self.min_ports, self.min_hosts):
            raise ValueError("max_sources >= 1、max_events_per_source >= min_ports, min_hosts にしてください")
        if any(not 0 <= p <= 65535 for p in self.ignore_ports):
            raise ValueError("ignore_ports は 0〜65535 にしてください")


@dataclass(frozen=True, slots=True)
class SynFloodConfig:
    """SYN flood: 1 つの宛先(IP)への SYN が、1 秒あたり syn_per_s 以上、sustain_s 秒続けて届く。"""

    enabled: bool = True
    syn_per_s: int = 200
    sustain_s: int = 3
    many_sources: int = 50  # 送信元がこれ以上バラバラなら「分散 / 送信元を偽っている」として重大度を上げる
    max_targets: int = 1000  # 同時に追跡する宛先の上限
    cooldown_s: float = 300.0

    def __post_init__(self) -> None:
        _positive(cooldown_s=self.cooldown_s)
        if self.syn_per_s < 1 or self.sustain_s < 1 or self.many_sources < 1 or self.max_targets < 1:
            raise ValueError("syn_per_s / sustain_s / many_sources / max_targets は 1 以上にしてください")


@dataclass(frozen=True, slots=True)
class DnsAnomalyConfig:
    """DNS の異常(UDP/53)。TCP 上の DNS は対象外。

    nxdomain_burst: 1 台の機器が、window_s 秒に「存在しない名前」の応答を nxdomain_burst 回以上受け取る(DGA のマルウェアなど)。
    odd_names: 長すぎる名前 / ランダムに見える長いラベルの問い合わせが、window_s 秒に odd_names 回以上(DNS トンネルなど)。
    query_flood: 1 台の機器が、1 秒に queries_per_s 回以上の問い合わせを sustain_s 秒続ける。
    """

    enabled: bool = True
    window_s: float = 60.0
    nxdomain_burst: int = 40
    odd_names: int = 10
    max_name_len: int = 120  # 名前全体(文字数)。通常の名前は 60 を超えることはほとんどない
    long_label_len: int = 40  # この長さ以上のラベルは「長い」
    entropy_bits: float = 3.5  # 長いラベルの 1 文字あたりのエントロピー(ランダムな文字列は 4 前後、英単語は 2.5〜3.2)
    ignore_suffixes: tuple[str, ...] = ("in-addr.arpa", "ip6.arpa")  # 長さ・ランダムさの判定から除く名前の末尾
    queries_per_s: int = 200
    sustain_s: int = 3
    max_clients: int = 5000
    cooldown_s: float = 600.0

    def __post_init__(self) -> None:
        _positive(window_s=self.window_s, cooldown_s=self.cooldown_s, entropy_bits=self.entropy_bits)
        if min(self.nxdomain_burst, self.odd_names, self.queries_per_s, self.sustain_s, self.max_clients) < 1:
            raise ValueError("nxdomain_burst / odd_names / queries_per_s / sustain_s / max_clients は 1 以上にしてください")
        if self.long_label_len < 8 or self.max_name_len < self.long_label_len:
            raise ValueError("long_label_len >= 8、max_name_len >= long_label_len にしてください")


@dataclass(frozen=True, slots=True)
class BeaconConfig:
    """ビーコニング: 内部の機器が、外部の同じ相手(アドレス + ポート)へ、ほぼ一定の間隔で繰り返し接続する(C2 の定期連絡など)。

    正規のものにも多い(NTP・更新確認・各種の死活監視)ので、ポートの除外と許可リストで運用して調整する。
    """

    enabled: bool = True
    min_events: int = 10  # 判定に必要な接続の回数
    max_events: int = 64  # 1 組について覚える接続の数
    min_interval_s: float = 10.0  # これより短い間隔の接続は、同じ「まとまり」とみなして 1 回と数える
    max_interval_s: float = 3600.0
    max_jitter: float = 0.15  # 間隔のばらつき(中央値からの絶対偏差の中央値 / 中央値)がこれ以下なら「規則的」
    ignore_ports: tuple[int, ...] = (53, 123, 5353, 67, 68, 1900)  # DNS・NTP・mDNS・DHCP・SSDP
    max_pairs: int = 20_000
    expire_s: float = 7200.0  # これだけ接続が無い組は忘れる
    cooldown_s: float = 21_600.0

    def __post_init__(self) -> None:
        _positive(min_interval_s=self.min_interval_s, max_interval_s=self.max_interval_s, expire_s=self.expire_s, cooldown_s=self.cooldown_s)
        if not 4 <= self.min_events <= self.max_events:
            raise ValueError("4 <= min_events <= max_events にしてください")
        if self.min_interval_s > self.max_interval_s:
            raise ValueError("min_interval_s <= max_interval_s にしてください")
        if not 0 < self.max_jitter < 1:
            raise ValueError("max_jitter は 0 より大きく 1 より小さい数にしてください")
        if self.max_pairs < 1:
            raise ValueError("max_pairs は 1 以上にしてください")
        if any(not 0 <= p <= 65535 for p in self.ignore_ports):
            raise ValueError("ignore_ports は 0〜65535 にしてください")


@dataclass(frozen=True, slots=True)
class BadIpConfig:
    """悪性 IP: 自分で用意した一覧(1 行 1 件の IP / CIDR。# 以降はコメント)のアドレスと通信した。

    一覧は**ネットワークから取得しない**(設定したファイルだけを、起動時に読む)。更新したら再起動する。
    """

    enabled: bool = True
    files: tuple[str, ...] = ()  # 空なら、この検知器は何もしない
    max_entries: int = 2_000_000
    cooldown_s: float = 3600.0

    def __post_init__(self) -> None:
        _positive(cooldown_s=self.cooldown_s)
        if self.max_entries < 1:
            raise ValueError("max_entries は 1 以上にしてください")
        if any(not f for f in self.files):
            raise ValueError("files に空のパスは書けません")


@dataclass(frozen=True, slots=True)
class DetectConfig:
    enabled: bool = True
    allowlist: tuple[str, ...] = ()  # このアドレス / ネットワークが関わるアラートは出さない(自分の脆弱性スキャナなど)
    home_nets: tuple[str, ...] = ()  # 「内部」とみなす範囲(空 = プライベートアドレス全般)
    recent_max: int = 200  # 画面・API 用に、メモリに覚えておく直近のアラートの数
    max_cooldown_keys: int = 10_000
    port_scan: PortScanConfig = field(default_factory=PortScanConfig)
    syn_flood: SynFloodConfig = field(default_factory=SynFloodConfig)
    dns: DnsAnomalyConfig = field(default_factory=DnsAnomalyConfig)
    beacon: BeaconConfig = field(default_factory=BeaconConfig)
    bad_ip: BadIpConfig = field(default_factory=BadIpConfig)

    def __post_init__(self) -> None:
        _check_nets("allowlist", self.allowlist)
        _check_nets("home_nets", self.home_nets)
        if self.recent_max < 1 or self.max_cooldown_keys < 1:
            raise ValueError("recent_max / max_cooldown_keys は 1 以上にしてください")
