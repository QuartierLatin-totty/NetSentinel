"""検知の設定(すべて不変・検査つき)。既定値は「家庭の LAN で誤検知が出にくい」側に倒してある(見逃しより、毎日の誤警報で
アラートを見なくなることのほうが、監視としては危険)。実際の通信で調整するには `netsentinel detect pcap`(docs/detect.md)。
"""

from __future__ import annotations

import ipaddress
import math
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
    fanout が有効なとき、区間ごとの**相手**の上限は min_peers(重大度の判定のため、全体の枠の 1/8 までは min_peers の 3 倍)まで自動で
    広がる。メモリの上限は max_set_entries で決まり、変わらない。
    """

    slot_s: int = 10
    slots: int = 60
    max_hosts: int = 1024
    max_distinct: int = 256
    max_set_entries: int = 50_000
    eval_interval_s: int = 5  # 検知が集計を調べる間隔(秒。パケットの時刻で数える)。短いほど早く気づくが、費用が増える

    def __post_init__(self) -> None:
        if min(self.slot_s, self.slots, self.max_hosts, self.max_distinct, self.max_set_entries, self.eval_interval_s) < 1:
            raise ValueError("AggregateConfig の値はすべて 1 以上にしてください")


@dataclass(frozen=True, slots=True)
class FanoutConfig:
    """外部への大量接続: 内部ホスト 1 台が、window_s 秒ほどのあいだに min_peers 台以上の**違う外部アドレス**と通信した(成功した通信も数える)。

    port_scan の横方向は「応答の無い短い接続」だけを数える。こちらは、応答があった通信も含めた、相手の数そのもの。
    ブラウザの閲覧や P2P(BitTorrent など)でも多くなるので、既定は家庭の LAN で普通は届かない数にしてある。
    窓は 10 秒の区間の数に切り上げる(window_s = 60 なら 6 区間 = 50〜60 秒)。集計を覚えている時間(slot_s × slots)より長くは指定できない。
    """

    enabled: bool = True
    window_s: float = 60.0
    min_peers: int = 300
    cooldown_s: float = 600.0

    def __post_init__(self) -> None:
        _positive(window_s=self.window_s, cooldown_s=self.cooldown_s)
        if self.min_peers < 2:
            raise ValueError("min_peers は 2 以上にしてください")


@dataclass(frozen=True, slots=True)
class ConnFailConfig:
    """接続の失敗と、総当たりの兆候。

    rejected: 内部ホスト 1 台が、window_s 秒ほどのあいだに RST を min_fails 個以上受け取り、かつ外向きの接続試行(SYN)の min_fail_ratio 以上
              (閉じたポートへの接続の繰り返し・アドレスの探索)。
    repeated_short: 同じ相手の同じポート(repeat_ports: SSH / Telnet / RDP / SMB / VNC / FTP)への、短い(max_short_s 秒以内)で応答のあった TCP 接続が
              repeat_window_s 秒に min_repeats 回以上(パスワードの総当たりの兆候)。認証の成否は暗号化されていて分からないので、「疑い」にとどめる。
    """

    enabled: bool = True
    window_s: float = 60.0
    min_fails: int = 50
    min_fail_ratio: float = 0.5
    repeat_ports: tuple[int, ...] = (21, 22, 23, 445, 3389, 5900)
    repeat_window_s: float = 120.0
    min_repeats: int = 20
    max_short_s: float = 10.0
    max_keys: int = 10_000
    cooldown_s: float = 600.0

    def __post_init__(self) -> None:
        _positive(window_s=self.window_s, repeat_window_s=self.repeat_window_s, max_short_s=self.max_short_s, cooldown_s=self.cooldown_s)
        if self.min_fails < 1 or self.min_repeats < 2 or self.max_keys < 1:
            raise ValueError("min_fails / min_repeats / max_keys の値が小さすぎます")
        if not 0 < self.min_fail_ratio <= 1:
            raise ValueError("min_fail_ratio は 0 より大きく 1 以下にしてください")
        if any(not 0 < p <= 65535 for p in self.repeat_ports):
            raise ValueError("repeat_ports は 1〜65535 にしてください")


@dataclass(frozen=True, slots=True)
class VolumeConfig:
    """送信量の急増(固定しきい値): 内部ホスト 1 台が、外部へ window_s 秒ほどのあいだに min_bytes_out バイト以上を送った。

    フローは終わるか 30 分ごとにしか出ないので、パケットから時間窓で数える(送っている最中に気づく)。LAN の中の通信(NAS へのバックアップなど)は数えない。
    クラウドへのバックアップ・動画のアップロードでも超えるので、既定は大きめ(10 分で 2 GiB ≒ 平均 29 Mbit/s)。普段の量との比較(基準線)は Step 18。
    """

    enabled: bool = True
    window_s: float = 600.0
    min_bytes_out: int = 2 * 1024**3
    cooldown_s: float = 3600.0

    def __post_init__(self) -> None:
        _positive(window_s=self.window_s, cooldown_s=self.cooldown_s)
        if self.min_bytes_out < 1:
            raise ValueError("min_bytes_out は 1 以上にしてください")


@dataclass(frozen=True, slots=True)
class LongConnConfig:
    """長時間の外部接続: 内部ホストと外部アドレスの通信が、min_duration_s 秒以上、途切れずに続いている(フローの区切り = 30 分ごとに判定する)。

    プッシュ通知・VPN・SSH・ストリーミングなど、正当な常時接続が多いので、**既定は無効**(重大度も確信度も低)。必要なら有効にして、ignore_ports で除く。
    """

    enabled: bool = False
    min_duration_s: float = 4 * 3600.0
    ignore_ports: tuple[int, ...] = ()
    max_flows: int = 10_000
    cooldown_s: float = 21_600.0

    def __post_init__(self) -> None:
        _positive(min_duration_s=self.min_duration_s, cooldown_s=self.cooldown_s)
        if self.max_flows < 1:
            raise ValueError("max_flows は 1 以上にしてください")
        if any(not 0 <= p <= 65535 for p in self.ignore_ports):
            raise ValueError("ignore_ports は 0〜65535 にしてください")


@dataclass(frozen=True, slots=True)
class OddPacketConfig:
    """形のおかしいパケット。

    odd_tcp_flags: 同じ送信元の、ありえない TCP フラグの組み合わせ(フラグ無し = NULL、FIN+PSH+URG = Xmas、SYN+FIN、SYN+RST)が window_s 秒に min_flag_packets 個以上
                   (スキャナや OS 判別の探り)。
    udp_scan: 同じ相手へ、同じ機器から「ポートに到達できない」の ICMP(ICMPv4 type 3 code 3 / ICMPv6 type 1 code 4)が window_s 秒に min_unreachable 個以上
                   (UDP のポートスキャンを受けている。UDP スキャンは、閉じたポートからこの応答が返る)。
    """

    enabled: bool = True
    window_s: float = 60.0
    min_flag_packets: int = 5
    min_unreachable: int = 30
    max_sources: int = 10_000
    cooldown_s: float = 600.0

    def __post_init__(self) -> None:
        _positive(window_s=self.window_s, cooldown_s=self.cooldown_s)
        if self.min_flag_packets < 1 or self.min_unreachable < 2 or self.max_sources < 1:
            raise ValueError("min_flag_packets / min_unreachable / max_sources の値が小さすぎます")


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


_DNS_DOMAIN_IGNORE = (
    "in-addr.arpa", "ip6.arpa",  # 逆引き
    "sophosxl.net", "sophosxl.com", "avts.mcafee.com", "spamhaus.org", "spamcop.net", "barracudacentral.org",  # ウイルス対策・RBL(ランダムな名前で大量に引く)
    "cloudfront.net", "akamaiedge.net", "akadns.net", "edgekey.net", "amazonaws.com", "googleusercontent.com", "googlevideo.com",  # CDN・クラウド
)


@dataclass(frozen=True, slots=True)
class DnsDomainConfig:
    """登録ドメイン単位の DNS の検知(DNS トンネル・DGA らしさ)。UDP/53 のみ。

    dns_tunnel: 1 台が、同じ登録ドメインの違う名前を window_s 秒に tunnel_names 種類以上・合計 tunnel_chars 文字以上、ランダムに見える名前で問い合わせる。
                または、TXT / NULL の問い合わせで違う名前を txt_names 種類以上。
    dga_suspect: 1 台が、存在しない(NXDOMAIN)ランダムに見えるドメインを dga_window_s 秒に dga_names 種類以上引き、存在しなかったドメインの dga_ratio 以上がそうである。
    登録ドメインは簡易の判定(末尾 2 ラベル。co.jp などは 3)。ignore_domains の名前(とその下)は見ない。
    """

    enabled: bool = True
    window_s: float = 300.0
    tunnel_names: int = 50
    tunnel_chars: int = 1000
    txt_names: int = 20
    dga_window_s: float = 600.0
    dga_names: int = 8
    dga_ratio: float = 0.6
    ignore_domains: tuple[str, ...] = _DNS_DOMAIN_IGNORE
    max_domains: int = 20000  # 組(機器, ドメイン)の上限(1 組あたり約 200 バイト)
    max_clients: int = 5000
    cooldown_s: float = 3600.0

    def __post_init__(self) -> None:
        _positive(window_s=self.window_s, dga_window_s=self.dga_window_s, cooldown_s=self.cooldown_s)
        if min(self.tunnel_names, self.tunnel_chars, self.txt_names, self.dga_names, self.max_domains, self.max_clients) < 1:
            raise ValueError("tunnel_names / tunnel_chars / txt_names / dga_names / max_domains / max_clients は 1 以上にしてください")
        if not 0.0 < self.dga_ratio <= 1.0:
            raise ValueError("dga_ratio は 0 より大きく 1 以下にしてください")
        if self.tunnel_names > 500:
            raise ValueError("tunnel_names は 500 以下にしてください(名前の表が 1024 ビットで、それ以上は数えられません)")


_DOH_NAMES = (
    "dns.google", "dns.google.com", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "dns.adguard.com", "dns.adguard-dns.com",
    "doh.opendns.com", "dns.nextdns.io", "doh.dns.sb", "dns.alidns.com", "doh.pub", "dns.twnic.tw", "doh.libredns.gr", "dns.mullvad.net",
)  # DoH(HTTPS 上の DNS)を提供する、広く知られた事業者の名前(SNI)。末尾が一致すれば同じ事業者とみなす


@dataclass(frozen=True, slots=True)
class DnsServerConfig:
    """DNS の使い方の変化(UDP/53 の問い合わせ・TLS の接続): 想定外の DNS サーバー・DoT(853/tcp)・DoH(既知の事業者への TLS)。

    DoT / DoH は中身が見えないので、DNS の検知(トンネル・DGA など)をすり抜ける。ここは「使っていること」を知らせるだけで、悪性とは言わない(severity LOW)。
    new: 学習を終えた内部ホストが、初めての外部の DNS サーバーに問い合わせた。
    expected_servers: 空でなければ、ここに無いサーバー(内部も含む)への問い合わせを unexpected として知らせる(その場合 new は出さない)。
    dot / doh: DoT(宛先ポート 853 の TLS)/ DoH(SNI が doh_names + 既知の事業者の名前)の利用。
    new は「初めて」の記録([detect.history])、dot / doh は TLS の抽出([detect.tls])が無効だと、材料が無いので出ない(エラーにはしない)。
    """

    enabled: bool = True
    new: bool = True
    dot: bool = True
    doh: bool = True
    expected_servers: tuple[str, ...] = ()
    doh_names: tuple[str, ...] = ()  # 既知の一覧(組み込み)に足す名前
    cooldown_s: float = 86400.0
    max_reported: int = 4096  # 同じ(機器, 相手)を、cooldown のあいだ繰り返し数えないための記憶の上限

    def __post_init__(self) -> None:
        _positive(cooldown_s=self.cooldown_s)
        _check_nets("[detect.dns_server] expected_servers", self.expected_servers)
        if self.max_reported < 1:
            raise ValueError("max_reported は 1 以上にしてください")
        for n in self.doh_names:
            if not n.strip().strip(".") or any(c.isspace() for c in n):
                raise ValueError(f"[detect.dns_server] doh_names に名前として読めない値があります: {n!r}")
        if self.enabled and not (self.new or self.dot or self.doh or self.expected_servers):
            raise ValueError("[detect.dns_server] は、new / dot / doh / expected_servers のどれかを有効にしてください(使わないなら enabled = false)")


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
    by_name: bool = True  # TLS の SNI ごとの組も数える(接続先のアドレスが変わるビーコン用。[detect.tls] が無効なら、名前が分からないので働かない)
    max_size_jitter: float = 0.2  # 送信バイト数のばらつき(同じ指標)がこれ以下なら「大きさもそろっている」(確信度を 1 段上げる)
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
        if not 0 < self.max_size_jitter < 1:
            raise ValueError("max_size_jitter は 0 より大きく 1 より小さい数にしてください")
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
class BadNameConfig:
    """悪性ドメイン: 自分で用意した一覧(1 行 1 件のドメイン名。# 以降はコメント。hosts 形式 "0.0.0.0 example.test" も読む)の名前を、
    内部の機器が DNS で問い合わせた(MEDIUM)/ TLS の接続先(SNI)にした(HIGH)。一覧の名前の配下(サブドメイン)も一致とする。

    一覧は**ネットワークから取得しない**(設定したファイルだけを、起動時に読む)。更新したら再起動する。files が空なら、何もしない。
    メモリは 1 件あたり約 100 バイト。**自動の遮断には結び付けない**(ドメインの一覧は、共有サイトや CDN を巻き込むことがあるので、判断は人が行う)。
    """

    enabled: bool = True
    files: tuple[str, ...] = ()
    max_entries: int = 500_000
    max_file_bytes: int = 32 * 1024 * 1024
    dns: bool = True  # DNS の問い合わせ
    sni: bool = True  # TLS の SNI
    cooldown_s: float = 3600.0
    max_reported: int = 4096

    def __post_init__(self) -> None:
        _positive(cooldown_s=self.cooldown_s)
        if min(self.max_entries, self.max_file_bytes, self.max_reported) < 1:
            raise ValueError("max_entries / max_file_bytes / max_reported は 1 以上にしてください")
        if any(not f for f in self.files):
            raise ValueError("[detect.bad_name] の files に空のパスは書けません")
        if self.enabled and self.files and not (self.dns or self.sni):
            raise ValueError("[detect.bad_name] は、dns / sni のどちらかを有効にしてください(使わないなら enabled = false)")


@dataclass(frozen=True, slots=True)
class HistoryConfig:
    """「初めて」の記録(Step 18): 内部ホストごとに、初めて見た相手・ポート・DNS の名前を、時刻つきで覚える(DB に保存。再起動をまたぐ)。

    フローの終了時と DNS の問い合わせだけから作るので、パケットごとの負荷は増えない。メモリは max_entries 件まで(超えたら、最後に
    見た時刻が古いものから忘れる)、1 ホストは max_per_host 件まで(超えたホストは、新しい記録を増やさない = 「初めて」と判定しない)。
    ホストごとに、初めて見てから learning_hours 時間は「学習中」で、「初めて」を根拠にも基準線の検知にも使わない。
    """

    enabled: bool = True
    max_entries: int = 50_000
    max_per_host: int = 20_000
    learning_hours: float = 48.0
    novelty_boost: bool = True  # 学習を終えたホストが「初めての相手」に接続していたら、他の検知の確信度を 1 段上げる

    def __post_init__(self) -> None:
        if self.max_entries < 1 or self.max_per_host < 1:
            raise ValueError("max_entries / max_per_host は 1 以上にしてください")
        if self.learning_hours < 0:
            raise ValueError("learning_hours は 0 以上にしてください")


@dataclass(frozen=True, slots=True)
class BaselineConfig:
    """基準線からの逸脱(Step 18): ホストごとの 1 時間の「外部への送信量」と「接続先の数」を、直近 window_hours 時間のうち通信のあった時間の
    中央値と MAD(中央値からのずれの中央値)で比べる。機械学習ではなく、統計の式だけ。

    しきい値 = max(中央値 + k_mad × 1.4826 × MAD、中央値 × min_ratio、下限(min_bytes_out / min_peers))。
    中央値が 0 に近い・ばらつきが 0 のホストでも、下限と倍率があるので、わずかな増加では出ない。
    いまの 1 時間が途中でも、すでにしきい値を超えたら出す(量は増える一方なので、取り消されない)。時間帯(昼・夜)は考慮しない。
    """

    enabled: bool = True
    window_hours: int = 168
    min_samples: int = 12  # 通信のあった時間が、これ未満のホストは判定しない
    k_mad: float = 6.0
    min_ratio: float = 3.0
    min_bytes_out: int = 64 * 1024 * 1024
    min_peers: int = 50
    cooldown_s: float = 21600.0
    max_hosts: int = 1024
    max_peer_entries: int = 50_000  # 1 時間の接続先の数えるための、全ホストの合計の上限(超えたら「以上」)

    def __post_init__(self) -> None:
        if min(self.window_hours, self.min_samples, self.min_bytes_out, self.min_peers, self.max_hosts, self.max_peer_entries) < 1:
            raise ValueError("BaselineConfig の個数・量はすべて 1 以上にしてください")
        _positive(k_mad=self.k_mad, min_ratio=self.min_ratio, cooldown_s=self.cooldown_s)
        if self.min_samples > self.window_hours:
            raise ValueError("min_samples は window_hours 以下にしてください")


@dataclass(frozen=True, slots=True)
class TlsConfig:
    """TLS の ClientHello の抽出(Step 19): TCP の先頭の ClientHello から、SNI・ALPN・版・暗号スイートなどを取り出す(暗号化されたあとは読まない)。

    1 パケットに収まる ClientHello は、状態を持たずに読む。分割されたものだけ、上限つき(1 接続 8 KiB・同時 512 接続・合計 4 MiB・5 秒)で
    先頭を並べ直す(docs/tls.md)。上限は、安全のために固定してある。取り出した結果は、のちの検知(JA4・SNI)の材料になる。単独ではアラートを出さない。
    """

    enabled: bool = True
    max_entries: int = 20_000  # (ホスト, JA4, SNI, 宛先)の記録の、メモリの上限(1 件あたり約 0.4 KB。超えたら、更新の古いホストの古い記録から忘れる)
    max_per_host: int = 128  # 1 ホストの上限(超えたら、そのホストの古い記録から忘れる)

    def __post_init__(self) -> None:
        if self.max_entries < 1 or self.max_per_host < 1:
            raise ValueError("[detect.tls] の max_entries / max_per_host は 1 以上にしてください")


@dataclass(frozen=True, slots=True)
class Ja4Config:
    """JA4(TLS クライアントの指紋)の検知(Step 20)。**JA4 だけでは「悪性」とは言わない**: JA4 はクライアントの実装(ブラウザ・ライブラリ・OS)を表すだけで、
    正規のソフトでも更新・別のアプリで変わる。ここでは「そのホストがいつもと違う」「実装が混ざっている」「自分で用意した一覧に載っている」「古い TLS」だけを、
    確信度の低い通知(LOW)として出し、根拠(JA4・SNI・宛先・そのホストの普段)を添える。自動の対応には使わない。

    new: 学習を終えたホストが、初めての JA4 を使った。そのホストが TLS を使い始めて間もない・記録が上限に達しているときは出さない。
    diverse: 1 ホストが window_s 秒のあいだに max_distinct 種類以上の JA4 を使った(クライアントを使い分けるツール・なりすましの疑いの手がかり。ブラウザ数個では届かない数)。
    watch_files: 自分で用意した JA4 の一覧(1 行 1 件。# 以降はコメント)。**ネットワークから取得しない**(起動時に読む)。載っている JA4 を使ったら出す。
    legacy: 提示した最高の TLS の版が 1.1 以下(古い機器・古いライブラリの手がかり)。
    """

    enabled: bool = True
    new: bool = True
    diverse: bool = True
    legacy: bool = True
    max_distinct: int = 8
    window_s: float = 3600.0
    watch_files: tuple[str, ...] = ()
    cooldown_s: float = 3600.0

    def __post_init__(self) -> None:
        _positive(window_s=self.window_s, cooldown_s=self.cooldown_s)
        if self.max_distinct < 2:
            raise ValueError("[detect.ja4] の max_distinct は 2 以上にしてください")
        if any(not f for f in self.watch_files):
            raise ValueError("[detect.ja4] の watch_files に空のパスは書けません")


@dataclass(frozen=True, slots=True)
class CorrelateConfig:
    """相関(同じホストの検知を 1 件にまとめる)と、ホストの危険度順(Step 22)。どちらも、保存したアラートを **読んで** 計算する(検知器には関わらない)。

    * incident: 同じホストのアラートを、`window_s` 秒より長く空かない限り 1 件にまとめる(1 件の長さは `max_span_s` まで)。
    * 危険度: アラートごとに「重大度の重み × 確信度の係数」を、古いほど半分ずつにして(`half_life_s`)足す。検知器ごとの上限は `detector_cap`
      (1 つの検知器が大量に出しても、順位を独り占めしない)。**確率ではない**。「どのホストから調べるか」の順番の目安で、内訳を必ず付けて出す。
    """

    window_s: float = 1800.0
    max_span_s: float = 86_400.0
    half_life_s: float = 21_600.0
    detector_cap: float = 12.0
    max_alerts: int = 5000  # 1 回の計算に使うアラートの上限(新しい方から)

    def __post_init__(self) -> None:
        _positive(window_s=self.window_s, max_span_s=self.max_span_s, half_life_s=self.half_life_s, detector_cap=self.detector_cap)
        if self.max_span_s < self.window_s:
            raise ValueError("max_span_s は window_s 以上にしてください")
        if not 1 <= self.max_alerts <= 10_000:
            raise ValueError("max_alerts は 1〜10000 にしてください")


@dataclass(frozen=True, slots=True)
class DetectConfig:
    enabled: bool = True
    allowlist: tuple[str, ...] = ()  # このアドレス / ネットワークが関わるアラートは出さない(自分の脆弱性スキャナなど)
    home_nets: tuple[str, ...] = ()  # 「内部」とみなす範囲(空 = プライベートアドレス全般)
    home_ipv6: str = "auto"  # 監視 IF のグローバル IPv6 プレフィックスを内部に足すか: "auto"(home_nets が空なら足す)/ "always" / "off"
    recent_max: int = 200  # 画面・API 用に、メモリに覚えておく直近のアラートの数
    max_cooldown_keys: int = 10_000
    port_scan: PortScanConfig = field(default_factory=PortScanConfig)
    syn_flood: SynFloodConfig = field(default_factory=SynFloodConfig)
    dns: DnsAnomalyConfig = field(default_factory=DnsAnomalyConfig)
    dns_domain: DnsDomainConfig = field(default_factory=DnsDomainConfig)
    dns_server: DnsServerConfig = field(default_factory=DnsServerConfig)
    beacon: BeaconConfig = field(default_factory=BeaconConfig)
    bad_ip: BadIpConfig = field(default_factory=BadIpConfig)
    bad_name: BadNameConfig = field(default_factory=BadNameConfig)
    fanout: FanoutConfig = field(default_factory=FanoutConfig)
    conn_fail: ConnFailConfig = field(default_factory=ConnFailConfig)
    volume: VolumeConfig = field(default_factory=VolumeConfig)
    long_conn: LongConnConfig = field(default_factory=LongConnConfig)
    odd_packets: OddPacketConfig = field(default_factory=OddPacketConfig)
    aggregate: AggregateConfig = field(default_factory=AggregateConfig)
    history: HistoryConfig = field(default_factory=HistoryConfig)
    baseline: BaselineConfig = field(default_factory=BaselineConfig)
    tls: TlsConfig = field(default_factory=TlsConfig)
    ja4: Ja4Config = field(default_factory=Ja4Config)
    correlate: CorrelateConfig = field(default_factory=CorrelateConfig)

    def __post_init__(self) -> None:
        _check_nets("allowlist", self.allowlist)
        _check_nets("home_nets", self.home_nets)
        if self.home_ipv6 not in ("auto", "always", "off"):
            raise ValueError(f'home_ipv6 は "auto" / "always" / "off" のどれかにしてください: {self.home_ipv6!r}')
        if self.recent_max < 1 or self.max_cooldown_keys < 1:
            raise ValueError("recent_max / max_cooldown_keys は 1 以上にしてください")
        if self.baseline.enabled and not self.history.enabled:
            raise ValueError("[detect.baseline] は「初めて」の記録を使います。[detect.history] enabled = false なら、[detect.baseline] も enabled = false にしてください")
        if self.ja4.enabled and not self.tls.enabled:
            raise ValueError("[detect.ja4] は TLS の抽出を使います。[detect.tls] enabled = false なら、[detect.ja4] も enabled = false にしてください")
        if self.fanout.enabled:  # 設定のままでは決して(または一部を)数えられない値は、黙って見落とさず、起動時に知らせる
            agg = self.aggregate
            if self.fanout.min_peers > agg.max_set_entries // 2:
                raise ValueError(f"[detect.fanout] min_peers = {self.fanout.min_peers} は、集計の枠では数えられません。"
                                 f"[detect.aggregate] max_set_entries(いま {agg.max_set_entries})を min_peers の 2 倍以上にしてください")
            if math.ceil(self.fanout.window_s / agg.slot_s) > agg.slots:
                raise ValueError(f"[detect.fanout] window_s = {self.fanout.window_s:g} が、集計を覚えている時間"
                                 f"([detect.aggregate] slot_s × slots = {agg.slot_s * agg.slots} 秒)を超えています")
