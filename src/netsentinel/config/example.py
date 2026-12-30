"""注釈つきの設定例。`netsentinel config example` が出す。値はすべて既定値(= 何も書かない設定と同じ動作)。

テストで「この例を読み込むと AppConfig() と等しい」ことを確かめているので、既定値を変えて例を直し忘れるとテストが落ちる。
"""

EXAMPLE = '''\
# NetSentinel の設定(TOML)。書かなかった項目は既定値になる。未知のキーは、綴りの誤りを防ぐためエラー。
# 配置: /etc/netsentinel/netsentinel.toml(他人が書き込めない権限にすること)  確認: netsentinel config check -c <このファイル>

[agent]                       # 特権を持つ capture-agent への接続(agent 自身の許可 IF などは agent の起動引数にある)
run_dir = "/run/netsentinel"  # agent のソケットがあるディレクトリ
uids = []                     # agent として許容する uid(uids と users が両方とも空 = root と自分自身)
users = []                    # 同じことをユーザー名で指定する。専用ユーザーで動かすなら ["netsentinel-agent"]
iface = ""                    # 監視するインターフェース(netsentinel run では必須。agent が許可しているもの)
# snaplen = 2048              # 1 フレームあたりの取得バイト数(既定 2048。agent の --max-snaplen 以下にする。小さいと長い DNS 名・TLS が解析できない)
# bpf_filter = "not port 22"  # カーネルで絞る BPF 式(省略 = 全部)
loopback_interfaces = []      # IN 側の複製を数えない IF 名(iface が "lo" なら自動)
reconnect_initial_s = 0.5     # agent と切れたときの再接続の間隔(最初)
reconnect_max_s = 30.0        #   (指数的に伸ばして、この上限まで)
reconnect_factor = 2.0
give_up_after_s = 0.0         # この秒数つながらなければ終了する(0 = あきらめずに待つ)

[logging]
level = "INFO"                # DEBUG | INFO | WARNING | ERROR
format = "text"               # text | json
file = ""                     # 空 = 標準エラーのみ(systemd なら journal)。指定すると 0600 の回転ファイルにも書く
max_bytes = 10485760
backups = 5
stats_interval_s = 60.0       # 稼働中の要約を INFO で出す間隔(0 = 出さない)

[service]
tick_interval_s = 1.0         # 時計を進め、健全性を判定する間隔
shutdown_timeout_s = 15.0     # 停止処理(残りの保存を含む)を待つ上限
notify_systemd = true         # systemd の Type=notify に READY / WATCHDOG を送る
queue_mb = 16                 # 解析を待つフレームを溜めておく量の上限(MiB)。超えたぶんは捨てて数える(取りこぼしとして健全性に出る)。小型機は 8

[storage]
backend = "sqlite"            # sqlite(標準・設定不要)| postgres(任意。複数台の集中管理など)| memory(テスト用)| none(保存しない)
path = "/var/lib/netsentinel/netsentinel.db"   # sqlite のファイル(0600 で作る)
dsn_env = "NETSENTINEL_DSN"   # postgres: 接続文字列を入れた環境変数
dsn_file = ""                 #   または、接続文字列を書いたファイル(0600 以下が必須)。パスワードをこの設定に書かないこと
store_flows = true
store_traffic = true
store_events = true
store_alerts = true           # 検知のアラートを保存する
store_history = true          # 「初めて」の記録と 1 時間の要約(基準線の材料)を保存する。false だと、再起動のたびに学習をやり直す
flush_interval_s = 2.0        # まとめて書き込む間隔
batch_size = 500
queue_max = 20000             # DB が遅い/止まっているときに溜める上限(超えたら捨てて数える。メモリは増えない)
purge_interval_s = 3600.0     # 古いデータを消す間隔
purge_batch = 5000            # 1 回の DELETE で消す行数の上限(長いロックを避ける)
traffic_grace_s = 120.0       # 1 分バケットは、終わってからこの秒数後に確定して保存する

[storage.retention]           # 保存期間(日)と容量の上限。0 = 削除しない。LAN のほかの人の通信も記録されうるので、短めにしてある(docs/storage.md)
flows_days = 30.0
traffic_days = 365.0          # 1 分ごとの通信量(宛先は含まない)
events_days = 180.0
alerts_days = 90.0            # 検知のアラート
response_days = 365.0         # 対応(遮断)の記録と監査
history_days = 30.0           # 「初めて」の記録(宛先の名前 = SNI・ドメインを含む)と、ホストごとの 1 時間の要約
max_size_mb = 2048            # 保存するデータの上限(MB)。超えそうなら古いフローから消し、アラートと学習は最後まで残す。0 = 上限なし
min_free_mb = 512             # DB を置いたディスクの空きがこれを切ったら警告する(SQLite のみ)。0 = 調べない

[flow]                        # フロー追跡(docs/flow.md)。時間はパケットの時刻
tcp_idle_timeout_s = 300.0
other_idle_timeout_s = 60.0
unanswered_timeout_s = 30.0
closed_linger_s = 10.0
active_timeout_s = 1800.0
sweep_interval_s = 1.0
max_flows = 50000
max_unanswered = 25000

[stats]                       # 統計(docs/stats-and-live.md)
keep_seconds = 600
keep_minutes = 1440
top_capacity = 512
top_bucket_s = 10
top_buckets = 6

[api]                         # 読み取り専用の API + WebSocket(docs/api.md)。既定では無効。ループバック(自分自身)でしか待ち受けない
enabled = false
ui = true                      # ダッシュボード(ブラウザ用のページ。docs/ui.md)も配る。API だけなら false
host = "127.0.0.1"            # ループバックの IP アドレスだけ(127.0.0.0/8 または ::1)。別の機器から見るときは SSH のポート転送(ssh -L)
port = 8765
token_env = "NETSENTINEL_API_TOKEN"   # トークンを入れた環境変数(32 文字以上。`netsentinel api token` で作る)
token_file = ""               #   または、トークンを書いたファイル(0600 以下が必須)
allowed_origins = []          # 既定(http://127.0.0.1:<port> と http://localhost:<port>)に加えて許す Origin
max_connections = 32          # 同時接続の上限(WebSocket を含む)
max_ws_clients = 8
request_timeout_s = 10.0      # リクエストの読み取りの上限(遅い攻撃への備え)
ws_send_timeout_s = 5.0       # 送信がこれだけ詰まった WebSocket クライアントは切る
ws_auth_timeout_s = 5.0       # WebSocket に接続してから、認証を済ませるまでの猶予
ws_idle_timeout_s = 60.0      # クライアントから何も届かない(ping への pong も無い)ときに切る

[detect]                      # 検知(docs/detect.md)。読み取り専用: 通信を止める処理は無い。アラートは保存・API・画面・ログに出る
enabled = true
allowlist = []                # このアドレス / ネットワーク(CIDR)が関わるアラートは出さない(自分の脆弱性スキャナなど)
home_nets = []                # 「内部」とみなす範囲(空 = プライベートアドレス全般)
home_ipv6 = "auto"            # 監視 IF のグローバル IPv6 プレフィックスも内部にする: auto(home_nets が空なら)/ always / off
recent_max = 200              # 画面・API 用に覚えておく直近のアラートの数
max_cooldown_keys = 10000

[detect.port_scan]            # 短時間に、応答の無い接続を多数のポート / 相手へ試す送信元
enabled = true
window_s = 60.0
min_ports = 15                # 同じ相手の違うポートがこれ以上(vertical)
min_hosts = 15                # 同じポートを違う相手にこれ以上(horizontal)
max_sources = 10000
max_events_per_source = 4096
ignore_ports = []
cooldown_s = 600.0            # 同じ相手への同じ警告を、この秒数のあいだ 1 回にまとめる

[detect.syn_flood]            # 1 つの宛先へ、SYN が毎秒 syn_per_s 以上、sustain_s 秒続く
enabled = true
syn_per_s = 200
sustain_s = 3
many_sources = 50             # 送信元がこれ以上バラバラなら、重大度を上げる
max_targets = 1000
cooldown_s = 300.0

[detect.dns]                  # DNS(UDP/53)の異常: NXDOMAIN の多発(DGA)・長くランダムな名前(トンネル)・問い合わせの洪水
enabled = true
window_s = 60.0
nxdomain_burst = 40
odd_names = 10
max_name_len = 120
long_label_len = 40
entropy_bits = 3.5
ignore_suffixes = ["in-addr.arpa", "ip6.arpa"]
queries_per_s = 200
sustain_s = 3
max_clients = 5000
cooldown_s = 600.0

[detect.dns_domain]           # 登録ドメイン単位の DNS(docs/detect.md): 同じドメインへの違う名前の大量の問い合わせ(トンネル)・存在しないランダムなドメイン(DGA)。自動の対応には使わない
enabled = true
window_s = 300.0              # トンネル: 同じ(機器, ドメイン)を数える窓
tunnel_names = 50             # 窓の中の違うサブドメインの数(ランダムに見える名前が半数以上のとき)
tunnel_chars = 1000           # そのサブドメイン部分の合計の文字数
txt_names = 20                # TXT / NULL の問い合わせで、違う名前がこの数以上(大半が TXT / NULL のとき)
dga_window_s = 600.0          # DGA: 存在しなかったドメインを数える窓
dga_names = 8                 # 窓の中の、ランダムに見える別々のドメインの数
dga_ratio = 0.6               # 存在しなかった別々のドメインのうち、ランダムに見えるものの割合
ignore_domains = ["in-addr.arpa", "ip6.arpa", "sophosxl.net", "sophosxl.com", "avts.mcafee.com", "spamhaus.org", "spamcop.net", "barracudacentral.org", "cloudfront.net", "akamaiedge.net", "akadns.net", "edgekey.net", "amazonaws.com", "googleusercontent.com", "googlevideo.com"]  # この名前(とその下)は見ない。ランダムな名前を大量に引く正規のもの
max_domains = 20000           # 組(機器, ドメイン)の上限(1 組あたり約 200 バイト)
max_clients = 5000
cooldown_s = 3600.0

[detect.dns_server]           # DNS の使い方の変化(docs/detect.md): 想定外の DNS サーバー・DoT(853/tcp)・DoH(既知の事業者)。暗号化された DNS は中身が見えないので、「使っていること」を知らせる(LOW)。自動の対応には使わない
enabled = true
new = true                    # 学習を終えた機器が、初めての外部の DNS サーバーに問い合わせた
dot = true                    # 外部への 853/tcp の TLS
doh = true                    # SNI が、DoH を提供する既知の事業者の名前(dns.google・cloudflare-dns.com など。ECH で隠されると見えない)
expected_servers = []         # 空でなければ、ここに無い DNS サーバー(IP / CIDR。内部も含む)への問い合わせを unexpected として知らせる(その間、new は出さない)
doh_names = []                # 組み込みの DoH 事業者の一覧に足す名前(末尾が一致すればよい)
cooldown_s = 86400.0
max_reported = 4096

[detect.beacon]               # 内部 → 外部の、ほぼ一定間隔の繰り返し接続(C2 の定期連絡の疑い)
enabled = true
min_events = 10
max_events = 64
min_interval_s = 10.0
max_interval_s = 3600.0
max_jitter = 0.15             # 間隔のばらつき(MAD / 中央値)がこれ以下なら規則的
by_name = true                # TLS の SNI ごとの組も数える(接続先のアドレスが変わるビーコン用。2 つ以上のアドレスにわたるときだけ知らせる)
max_size_jitter = 0.2         # 送信バイト数のばらつき(MAD / 中央値)がこれ以下なら、確信度を 1 段上げる
ignore_ports = [53, 123, 5353, 67, 68, 1900]
max_pairs = 20000
expire_s = 7200.0
cooldown_s = 21600.0

[detect.bad_ip]               # 自分で用意した悪性 IP の一覧(1 行 1 件の IP / CIDR)と通信したら知らせる。一覧はネットワークから取得しない
enabled = true
files = []                    # 例: ["/etc/netsentinel/blocklist.txt"](空なら何もしない。更新したら再起動)
max_entries = 2000000
cooldown_s = 3600.0

[detect.bad_name]             # 自分で用意した悪性ドメインの一覧(1 行 1 件。hosts 形式も可)の名前(とその配下)を、DNS で問い合わせた / TLS の SNI にしたら知らせる。一覧はネットワークから取得しない。自動の遮断には使わない
enabled = true
files = []                    # 例: ["/etc/netsentinel/bad-domains.txt"](空なら何もしない。更新したら再起動)
max_entries = 500000          # 1 件あたり約 100 バイト
max_file_bytes = 33554432     # 1 ファイルの大きさの上限(32 MiB)
dns = true                    # DNS の問い合わせ(MEDIUM)
sni = true                    # TLS の SNI(HIGH)
cooldown_s = 3600.0
max_reported = 4096

[detect.aggregate]            # 内部ホストごとの集計(下の fanout / conn_fail / volume が使う)。すべて上限つき
slot_s = 10                   # 区間の幅(秒)
slots = 60                    # 覚える区間の数(10 秒 × 60 = 10 分)
max_hosts = 1024              # 追うホストの上限
max_distinct = 256            # 1 つの区間で数える、相手・ポートの種類の上限(相手は fanout の min_peers に合わせて自動で広がる)
max_set_entries = 50000       # 全体で覚える、相手・ポートの種類の上限(メモリの上限。fanout の min_peers の 2 倍以上が必要)
eval_interval_s = 5           # 検知が集計を調べる間隔(秒)。短いほど早く気づくが、CPU を使う

[detect.fanout]               # 外部への大量接続: 1 台が、window_s 秒ほどに min_peers 台以上の違う外部アドレスと通信(成功した通信も数える)
enabled = true
window_s = 60.0               # [detect.aggregate] の slot_s × slots(10 分)以下
min_peers = 300               # ブラウザや P2P でも増える。家庭の LAN で普通は届かない数
cooldown_s = 600.0

[detect.conn_fail]            # 接続の拒否(RST)の急増と、同じポートへの短い接続の多発(総当たりの疑い。認証の成否は分からない)
enabled = true
window_s = 60.0
min_fails = 50                # RST をこれ以上受け取り、かつ試行(SYN)の min_fail_ratio 以上
min_fail_ratio = 0.5
repeat_ports = [21, 22, 23, 445, 3389, 5900]   # FTP / SSH / Telnet / SMB / RDP / VNC
repeat_window_s = 120.0
min_repeats = 20              # 同じ相手の同じポートへ、短い接続がこの回数以上
max_short_s = 10.0            # 「短い」接続の上限(秒)
max_keys = 10000
cooldown_s = 600.0

[detect.volume]               # 送信量の急増(固定しきい値): 外部へ window_s 秒ほどに min_bytes_out バイト以上(LAN の中は数えない)
enabled = true
window_s = 600.0
min_bytes_out = 2147483648    # 2 GiB(10 分で。平均 29 Mbit/s)。クラウドへのバックアップでも超えるので大きめ
cooldown_s = 3600.0

[detect.long_conn]            # 長時間の外部接続(既定は無効: 通知・VPN・SSH などの常時接続が多い)。30 分ごとに判定する
enabled = false
min_duration_s = 14400.0
ignore_ports = []
max_flows = 10000
cooldown_s = 21600.0

[detect.odd_packets]          # ありえない TCP フラグ(NULL / Xmas / SYN+FIN / SYN+RST)と、ポート到達不能の ICMP の多発(UDP スキャンを受けている)
enabled = true
window_s = 60.0
min_flag_packets = 5
min_unreachable = 30
max_sources = 10000
cooldown_s = 600.0

[detect.history]              # 「初めて」の記録(docs/detect.md)。フローの終了と DNS の問い合わせだけから作る。DB に保存し、再起動をまたぐ
enabled = true
max_entries = 50000           # メモリに覚える件数の上限(1 件あたり約 0.4 KB。超えたら、最後に見た時刻が古いものから忘れる)
max_per_host = 20000          # 1 ホストの上限(超えたホストは、新しい記録を増やさず、「初めて」とも判定しない)
learning_hours = 48.0         # ホストを初めて見てから、この時間は学習中(「初めて」を根拠にも、基準線の検知にも使わない)
novelty_boost = true          # 学習を終えたホストが初めての相手に接続していたら、他の検知の確信度を 1 段上げる(単独では通知しない)

[detect.baseline]             # 基準線からの逸脱: ホストごとの 1 時間の外部への送信量・接続先の数が、そのホスト自身の普段から大きく外れた
enabled = true                # 「しきい値 = max(中央値 + k_mad × 1.4826 × MAD、中央値 × min_ratio、下限)」。学習中・記録が少ないホストは判定しない
window_hours = 168            # 基準にする期間(通信のあった時間を、直近これだけ覚える)
min_samples = 12              # 通信のあった時間が、これ未満のホストは判定しない
k_mad = 6.0
min_ratio = 3.0
min_bytes_out = 67108864      # 送信量の下限(64 MiB / 時間)。普段が少ないホストの、わずかな増加では出さない
min_peers = 50                # 接続先の数の下限(台 / 時間)
cooldown_s = 21600.0
max_hosts = 1024
max_peer_entries = 50000      # 1 時間の接続先を数えるための、全ホストの合計の上限(超えたら「以上」として数える)

[detect.tls]                  # TLS の ClientHello の抽出(docs/tls.md)。SNI・ALPN・版・暗号スイートを取り出して、画面の「TLS」と、のちの検知の材料にする
enabled = true                # 1 パケットで読めるものは状態を持たない。分割されたものだけ、上限つき(1 接続 8 KiB・512 接続・合計 4 MiB・5 秒)で並べ直す
max_entries = 20000           # (ホスト, JA4, SNI, 宛先)の記録のメモリの上限(1 件あたり約 0.4 KB。超えたら、更新の古いホストの古い記録から忘れる)
max_per_host = 128            # 1 ホストの上限(超えたら、そのホストの古い記録から忘れる)

[detect.ja4]                  # TLS クライアントの指紋(JA4。docs/tls.md): JA4 だけでは「悪性」とは言わない。確信度の低い「いつもと違う」を、根拠つきで知らせる。自動の対応には使わない
enabled = true                # [detect.tls] が有効なときだけ使える
new = true                    # 学習を終えたホストが、初めての JA4 を使った(TLS を見始めて learning_hours 時間は出さない)
diverse = true                # 1 ホストが window_s 秒のあいだに max_distinct 種類以上の JA4 を使った(NAT・プロキシの背後に多数の端末があると出る)
legacy = true                 # 提示した最高の版が TLS 1.1 以下(古い機器・ライブラリ)
max_distinct = 8
window_s = 3600.0
watch_files = []              # 自分で用意した JA4 の一覧(1 行 1 件。# 以降はコメント)。載っている JA4 を使ったら知らせる。ネットワークからは取得しない
cooldown_s = 3600.0

[detect.correlate]            # 相関と危険度順(docs/detect.md): 保存したアラートを読んで、同じホストの検知を 1 件(incident)にまとめ、ホストを「調べる順」に並べる。検知・対応には関わらない(読み取りだけ)
window_s = 1800.0             # このあいだ空かなければ、同じ incident にまとめる
max_span_s = 86400.0          # 1 件の incident の最長(これを超えたら分ける)
half_life_s = 21600.0         # 危険度の点数が半分になるまでの時間(古い検知ほど軽くなる)
detector_cap = 12.0           # 1 つの検知器が 1 ホストの点数に足せる上限(大量に出しても、順位を独り占めしない)
max_alerts = 5000             # 1 回の計算に使うアラートの上限(新しい方から)

[response]                    # 対応(docs/response.md)。**この機器の nftables だけ**を、期限つきで操作する。権限は別プロセス(responder)に分けてある
mode = "off"                  # off(何もしない)| dry_run(提案を記録するだけ)| approve(人が承認したものだけ適用)| auto(ルールどおり自動で適用)
socket = "/run/netsentinel-responder/responder.sock"   # responder(CAP_NET_ADMIN だけを持つ別プロセス)のソケット
ttl_s = 3600                  # 遮断する秒数。永続の遮断は無い(期限が来たら自動で解除される)
pending_timeout_s = 3600      # 承認待ちのまま、この秒数たった提案は期限切れにする
max_active = 256              # 同時に有効な遮断の上限
max_per_hour = 60             # 1 時間に増やせる遮断の上限
protect = []                  # 絶対に遮断しないアドレス / ネットワーク(自分自身・ゲートウェイ・DNS サーバは、自動で保護される)

[response.port_scan]          # ポートスキャン: 送信元からの受信(ingress)を遮断する(この機器が狙われているものだけ)
enabled = true
min_severity = 3              # これ以上の重大度のアラートだけが対象(1 LOW / 2 MEDIUM / 3 HIGH)
ttl_s = 0                     # 0 = 上の ttl_s

[response.bad_ip]             # 悪性 IP の一覧にある相手との通信: その相手への送信(egress)/ 受信(ingress)を遮断する
enabled = true
min_severity = 2
ttl_s = 0

[response.beacon]             # この機器から外部への規則的な接続(ビーコニングの疑い): 相手への送信(egress)を遮断する
enabled = true
min_severity = 2
ttl_s = 0

[health]                      # 監視の健全性の判定
window_s = 30.0
drop_warn_ratio = 0.0
drop_critical_ratio = 0.01
flow_table_warn_fraction = 0.9
silence_s = 30.0
'''


def example_toml() -> str:
    return EXAMPLE
