"""注釈つきの設定例。`netsentinel config example` が出す。値はすべて既定値(= 何も書かない設定と同じ動作)。

テストで「この例を読み込むと AppConfig() と等しい」ことを確かめているので、既定値を変えて例を直し忘れるとテストが落ちる。
"""

EXAMPLE = '''\
# NetSentinel の設定(TOML)。書かなかった項目は既定値になる。未知のキーは、綴りの誤りを防ぐためエラー。
# 配置: /etc/netsentinel/netsentinel.toml(他人が書き込めない権限にすること)  確認: netsentinel config check -c <このファイル>

[agent]                       # 特権を持つ capture-agent への接続(agent 自身の許可 IF などは agent の起動引数にある)
run_dir = "/run/netsentinel"  # agent のソケットがあるディレクトリ
uids = []                     # agent として許容する uid(空 = root と自分自身)。専用ユーザーで動かすなら、その uid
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

[storage]
backend = "none"              # none | memory(テスト用)| sqlite(小規模・設定不要)| postgres(推奨)
path = "/var/lib/netsentinel/netsentinel.db"   # sqlite のファイル(0600 で作る)
dsn_env = "NETSENTINEL_DSN"   # postgres: 接続文字列を入れた環境変数
dsn_file = ""                 #   または、接続文字列を書いたファイル(0600 以下が必須)。パスワードをこの設定に書かないこと
store_flows = true
store_traffic = true
store_events = true
store_alerts = true           # 検知のアラートを保存する
flush_interval_s = 2.0        # まとめて書き込む間隔
batch_size = 500
queue_max = 50000             # DB が遅い/止まっているときに溜める上限(超えたら捨てて数える。メモリは増えない)
purge_interval_s = 3600.0     # 古いデータを消す間隔
purge_batch = 5000            # 1 回の DELETE で消す行数の上限(長いロックを避ける)
traffic_grace_s = 120.0       # 1 分バケットは、終わってからこの秒数後に確定して保存する

[storage.retention]           # 保存期間(日)。0 = 削除しない
flows_days = 30.0
traffic_days = 365.0
events_days = 180.0
alerts_days = 365.0           # 検知のアラート
response_days = 365.0         # 対応(遮断)の記録と監査

[flow]                        # フロー追跡(docs/flow.md)。時間はパケットの時刻
tcp_idle_timeout_s = 300.0
other_idle_timeout_s = 60.0
unanswered_timeout_s = 30.0
closed_linger_s = 10.0
active_timeout_s = 1800.0
sweep_interval_s = 1.0
max_flows = 100000
max_unanswered = 50000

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

[detect.beacon]               # 内部 → 外部の、ほぼ一定間隔の繰り返し接続(C2 の定期連絡の疑い)
enabled = true
min_events = 10
max_events = 64
min_interval_s = 10.0
max_interval_s = 3600.0
max_jitter = 0.15             # 間隔のばらつき(MAD / 中央値)がこれ以下なら規則的
ignore_ports = [53, 123, 5353, 67, 68, 1900]
max_pairs = 20000
expire_s = 7200.0
cooldown_s = 21600.0

[detect.bad_ip]               # 自分で用意した悪性 IP の一覧(1 行 1 件の IP / CIDR)と通信したら知らせる。一覧はネットワークから取得しない
enabled = true
files = []                    # 例: ["/etc/netsentinel/blocklist.txt"](空なら何もしない。更新したら再起動)
max_entries = 2000000
cooldown_s = 3600.0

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
