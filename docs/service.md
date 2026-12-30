# Step 9: サービス化(`netsentinel run`)

常駐して監視し、結果を DB に残すための部品一式。**設定(TOML)・ログ・agent への再接続・DB(Repository + マイグレーション)・保存期間・systemd**。

```
agent ──Unix socket──▶ ReconnectingFrameSource ─▶ Pipeline ─▶ AnalysisSink ─▶ FlowTable / TrafficStats / DnsStats
 (CAP_NET_RAW のみ)                                                              │ フロー終了    │ 1 分ごと      │ 健全性の変化
                                                                                  ▼              ▼               ▼
                                                              StorageWriter(別スレッド・上限つきキュー)──▶ Repository ─▶ SQLite / PostgreSQL
                                                              Purger(別スレッド)──▶ 保存期間を過ぎたものを少しずつ削除
```

守っている方針は 4 つ。

1. **監視を止めない**: DB が落ちていても・遅くても、取り込みと統計は動く。保存だけが待ち、溢れた分は数えて健全性に出す。
2. **agent が落ちても止めない**: 再接続し続ける。ただし設定の誤り(許可されていない IF など)は待っても直らないので、終了する。
3. **直らない設定の誤りは、起動時に終了する**(終了コード 78。systemd は再起動を繰り返さない)。黙って動き続けない。
4. **特権は増やさない**: agent は設定ファイルも DB も知らない(`tests/unit/test_architecture.py` で機械検査)。core は capability を持たない。

## 使い方

```bash
netsentinel config example > netsentinel.toml     # 注釈つきの例(全項目が既定値)
netsentinel config check -c netsentinel.toml      # 構文・未知のキー・型・範囲・ファイル権限 + 運用上の注意
netsentinel db migrate -c netsentinel.toml        # スキーマを作る/更新する(run も自動で行う。事前に行いたいとき用)
netsentinel run -c netsentinel.toml               # 常駐して監視(Ctrl-C / SIGTERM で、残りを保存して終了)
netsentinel run -c netsentinel.toml --pcap a.pcapng   # agent の代わりに pcap を取り込む(特権不要。DB への取り込みの確認に)

netsentinel db status  -c netsentinel.toml        # 件数・スキーマ version・直近の run
netsentinel db flows   -c netsentinel.toml --since 2h --addr 10.0.0.5 --port 443
netsentinel db traffic -c netsentinel.toml --since 1d
netsentinel db events  -c netsentinel.toml --since 7d      # いつ「見えていなかった」か
netsentinel db alerts  -c netsentinel.toml --since 7d      # 検知のアラート(--detector --min-severity --addr --json)
netsentinel db purge   -c netsentinel.toml                 # 保存期間と容量の上限の削除を、いま実行
netsentinel db backup  -c netsentinel.toml copy.db         # SQLite の写し(動かしたままでよい。docs/storage.md)
netsentinel db compact -c netsentinel.toml                 # SQLite のファイルを作り直して小さくする(サービスを止めてから)
netsentinel live -i eth0 -c netsentinel.toml               # 端末表示も [flow] [stats] [health] を共有
```

設定ファイルの探索順: `--config` > 環境変数 `NETSENTINEL_CONFIG` > `/etc/netsentinel/netsentinel.toml`(あれば)> 既定値のみ。

| 終了コード | 意味 |
|---|---|
| 0 | 正常(停止要求 / 入力が尽きた) |
| 1 | 実行中の失敗(agent に再接続を諦めた、保存先の一時的な失敗、`--pcap` の取り込みで保存できなかった記録があるなど。再起動で直るかもしれない) |
| 2 | 使い方の誤り(引数・時刻の書式) |
| 78 | 設定の誤り(未知のキー、範囲外の値、DSN の権限、新しすぎる DB スキーマ、agent に拒否された)。`RestartPreventExitStatus=78` |

## 設定(TOML)

セクション: `[agent]` `[logging]` `[service]` `[storage]` `[storage.retention]` `[flow]` `[stats]` `[health]` `[detect]`(+ `[detect.port_scan]` `[detect.fanout]` `[detect.conn_fail]` `[detect.volume]` `[detect.long_conn]` `[detect.odd_packets]` `[detect.aggregate]` `[detect.history]` `[detect.baseline]` など。`docs/detect.md`)。`netsentinel config example` が、全項目を注釈つきで出す(`deploy/netsentinel.toml` と同一で、テストでずれを検出)。

| 方針 | 理由 |
|---|---|
| **未知のキーはエラー**(許される名前の一覧を添える) | `max_flow = 1000` のような綴り間違いが、黙って無視されて既定値で動くのが一番危険 |
| 型は厳密(`true` を数として受け付けない、文字列を数に直さない) | 取り違えの早期発見 |
| 範囲検査は、各設定クラスの `__post_init__`(`FlowConfig` などはコードと設定ファイルで同じもの) | 検査が 1 か所 |
| ファイルは通常のファイル・world-writable でない・256 KiB 以下、`O_NOFOLLOW` で開く | すり替え・巨大ファイル対策 |
| **秘密(DB のパスワード)は設定ファイルに書かない** | `NETSENTINEL_DSN` 環境変数、または `dsn_file`(group/other に権限があれば拒否)。ログ・例外には出ない(`redact_dsn`) |

`[agent] snaplen` の既定は **2048**(Step 15。長い DNS 名・TLS を読むのに必要。以前は書かないと agent の既定の 256 だった。`pcaptool record` の既定は今も agent の既定)。
agent の `--max-snaplen`(既定 2048)以下にすること。超えると、agent が `not_allowed` で断り、`netsentinel run` は理由つきで終了する。

agent の許可 IF などは、攻撃面を小さくするため**設定ファイルではなく agent の起動引数**(systemd のユニット)に残している。

`[service] queue_mb`(既定 16。Step 23)は、agent から受け取ったフレームを解析を待つあいだ溜めておく量の上限(MiB)。それまでは「256 バッチ」だけが上限で、
フレームの大きさしだいで最悪 100 MB を超えた。超えたぶんは捨てて数え(`pipeline.frames_dropped`)、健全性に出る。現在の量は `pipeline.queue_bytes` / `queue_bytes_peak`(スナップショット)。
RAM の少ない機器向けには、覚える量の上限だけを小さくした**小型プロファイル**がある(`netsentinel config example --profile small`、`deploy/netsentinel-small.toml`。導入手順は **`docs/install.md`**)。

## ログ

`netsentinel` ロガーに統一(`setup_logging`)。`format = "text"`(1 行)または `"json"`(1 行 1 JSON、`fields` に数値)。`file` を指定すると回転ファイル(0600、`O_NOFOLLOW`)にも書く。パケット由来の文字列は制御文字をエスケープする(ログ経由の端末・ログ基盤への注入を防ぐ)。`stats_interval_s` ごとに稼働の要約を INFO で出す。

## agent への再接続

`ReconnectingFrameSource`(`ipc/reconnect.py`)。

- 切断を検知したら例外にせず、**指数バックオフ(±10% のジッタ)で再接続**する。Pipeline は動き続け、停止要求にも応じる。
- **agent より先に core を起動してよい**(最初の接続失敗は、障害ではなく待ち)。
- 設定の誤り(`not_allowed` / `invalid_filter` / `permission_denied` / `bad_request` / `unknown_command`)は、待たずに終了。再起動後に agent の許可が変わっていた場合も同じ。
- `give_up_after_s`(既定 0 = 諦めない)を超えたら IpcError。
- 統計は再接続をまたいで**積み上がる**(agent は 0 から数え直す)。`reconnects` と `connected` を持ち、健全性に出る(`capture_down` CRITICAL / `agent_reconnected` WARN)。
- agent が居なくても core は起動して待つ(systemd には READY を送る)。接続できるまでは「取り込みを開始しました」と言わず、状態は「agent の接続待ち」。
  `systemctl status` の Status と、画面の「agent:」欄(`service.agent`)は、「agent の接続待ち」「agent に接続中」「agent との接続が切れています(再接続中)」「agent に再接続しました」のいずれか(Status は、接続前と接続直後は「agent の接続待ち: IF」「監視中: IF」)。
- **切れていた間のパケットは、取りようがない**。これは「見えていなかった区間」として DB の健全性イベントに残る。

## 保存(`netsentinel.storage`)

### Repository

`core/interfaces.py` の Protocol。実装は 3 つ: メモリ(テスト用)/ SQLite(標準ライブラリ。小規模な常用に)/ PostgreSQL(`psycopg` v3 を、使うときだけ import)。

契約(3 実装すべてに同じテストを当てる):
- 書き込みは 1 呼び出し = 1 トランザクション(全部入るか、StorageError)。
- フローは `(run_id, flow_id, segment)` で一意。**再試行しても重複しない**(`flow_id` は再起動で振り直されるので、run ごとに区別する)。
- 分の通信量は**加算**(再起動をまたいで同じ分を数えても、合計になる)。
- 失敗は `StorageError`。`retryable` が真なら待てば直るかもしれない(接続断・ロック)。
- 取りこぼしの記録(health_events)、run(起動 1 回ごと。異常終了は次の起動で `unclean` と記録)。

### スキーマとマイグレーション

テーブル: `runs` / `flows` / `traffic_minutes` / `health_events` / `alerts`(Step 13・マイグレーション v2。v4 で `confidence` と `subject` を追加)/ `seen_entries`・`host_hours`(Step 18・v5。「初めて」の記録と、ホストごとの 1 時間の要約。`docs/detect.md`)/ `tls_seen`(Step 20・v6。(ホスト, JA4, SNI, 宛先)ごとの初めて・最後・回数。`docs/tls.md`。`[storage] store_history` と `history_days` に従う)/ `suppressions`(Step 22・v7。誤検知として人が CLI で記録した、期限つきの規則。`docs/detect.md`。`response_days` を過ぎた期限切れのものは掃除される)/ `schema_migrations`。

- 適用済みの migration は**変えない**(変更は新しい version を足す)。SHA-256 チェックサムで改変を検出。
- DB のスキーマが**プログラムより新しければ拒否**(古いプログラムで壊さない)。欠番も拒否。
- 各 migration は 1 トランザクション。途中で失敗したら何も残らない。PostgreSQL は advisory lock で、複数の core が同時に migrate しない。
- SQL は `?` で書き、PostgreSQL 向けに `%s` へ変換。**利用者の入力はすべてプレースホルダ**で渡す(SQL 注入のテストあり)。
- SQLite の DB ファイルは 0600 で作る(既存ファイルの権限は変えない)。WAL。

### 書き込み(`StorageWriter`)

FlowTable は、フローが終わるたびに**パケット処理の途中で** `on_flow` を呼ぶ。そこで DB を待つと、DB の遅れがパケットの取りこぼしになる。そこで:

- `on_flow` / `add_traffic` / `add_event` は、ロックを取ってキューに積むだけ(待たない)。20,000 件を、DB が固まっている間に積んでも 2 秒かからないことをテストしている。
- 別スレッドが、`flush_interval_s` ごと(または `batch_size` 件たまったら)にバッチで書く。
- **キューは上限つき**(`queue_max`。既定 20,000 行。Step 23 で 50,000 から下げた)。溢れたら捨てて数える。通信量・イベントは別のキューで、フローの洪水に押し出されない。
- 待てば直る失敗は、バッチを残して間隔を倍々に伸ばして再試行(1 秒 → 60 秒)。回復したら 1 秒に戻る。
- 直らない失敗(1 行だけ不正など)は、バッチを二分割して原因の行だけを捨て、残りは保存する(`rejected` に数える)。
- 起動時に DB が落ちていても、取り込みは始める。接続できしだい run を作り、溜めた分を保存する。ただし**スキーマが新しすぎる/権限不備など直らない失敗は、起動時に終了**する。
- 停止時は期限(`shutdown_timeout_s`)まで書き切る。書けなかった分は `lost_on_close` に数え、ログに出す。
- 失われた行は、どの理由でも `stats().lost` に集約され、健全性の `storage_down` / `storage_lost` に出る。

### 分ごとの通信量

終わってから `traffic_grace_s`(既定 120 秒)たった分を、**1 分につき 1 回**保存する(遅れて届くパケットを待つ。grace を過ぎて届いた分は DB に入らないが、画面の統計には入る)。終了時に途中の分を 1 度だけ保存する。全部 0 の分は保存しない。保存則のテストあり(DB の合計 = 数えた総数)。

### 健全性イベント

毎秒ではなく、**変化したとき**(出現・レベルの変化・回復)だけ `health_events` に残す。`netsentinel db events` で「いつ何が見えていなかったか」が分かる。健全性の基準(増分の起点)は、取り込みの開始**前**に取る(開始直後の出来事も増分として見えるように)。

### 保存期間

`[storage.retention]` の日数(0 = 削除しない。フロー 30 / 通信量 365 / イベント 180 / アラート 365 / 履歴 90)。履歴は、「初めて」の記録が最後に見た時刻、1 時間の要約がその時間の終わりで判断する。起動の 30 秒後と `purge_interval_s` ごとに、**`purge_batch` 件ずつ古い順に**削除する(1 回の巨大な DELETE で書き込みを止めない)。基準はフローが `end_ns`、通信量が分の開始、イベントが時刻。run は、終了済みで、フロー・イベント・アラートが残っていないものだけ消す(実行中の run は決して消さない)。

## systemd

`deploy/netsentinel.service`(core)と `deploy/netsentinel-agent.service`(agent)。

| | agent | core |
|---|---|---|
| ユーザー | `netsentinel-agent` | `netsentinel` |
| capability | `CAP_NET_RAW` のみ | **なし** |
| アドレスファミリ | `AF_PACKET AF_UNIX AF_NETLINK` | `AF_UNIX AF_INET AF_INET6`(PostgreSQL 用) |
| Type | simple | **notify**(READY / STATUS / WATCHDOG。`WatchdogSec=30`) |
| 再起動 | on-failure | on-failure、**終了コード 78 は再起動しない** |

core は agent を `Wants=`(`Requires=` ではない)にしている: agent が落ちても core は止まらず、再接続する。

手順の要点(詳細は `deploy/` の各ファイルの先頭コメント):
```bash
# ユーザーとグループの作成・インストールは docs/install.md の 1(agent と core は別ユーザー、共通のグループ netsentinel)
sudo install -d -o root -g netsentinel -m 0750 /etc/netsentinel
sudo install -o root -g netsentinel -m 0640 deploy/netsentinel.toml /etc/netsentinel/netsentinel.toml   # 編集: [agent] iface, [storage] backend([agent] users は入っている)
sudo cp deploy/netsentinel-agent.service deploy/netsentinel.service /etc/systemd/system/ && sudo systemctl daemon-reload   # agent の --allow を監視する IF に
sudo systemctl enable --now netsentinel-agent netsentinel
journalctl -u netsentinel -f
```

**WSL2**: systemd は既定で無効のことがある(`/etc/wsl.conf` の `[boot] systemd=true`)。ユニットの文法は `systemd-analyze verify` で確認済みだが、**WSL2 での実起動は未検証**。

## PostgreSQL

```bash
pip install 'psycopg[binary]'          # core の標準ライブラリだけの方針の例外。PostgreSQL を使うときだけ
export NETSENTINEL_DSN='postgresql://netsentinel:...@127.0.0.1/netsentinel'   # または [storage] dsn_file(0600)
```
`[storage] backend = "postgres"`(任意。標準は SQLite。保存先・容量の上限・バックアップ・更新の手順は **`docs/storage.md`**)。スキーマの作成・更新ができる権限が要る(権限を分けたい場合は、管理者が `netsentinel db migrate` を済ませておく)。

**実 DB のテスト**(開発環境の PostgreSQL 16 で確認済み。自分の環境の版でも実行できる):
```bash
export NETSENTINEL_TEST_PG_DSN='postgresql://user:pw@127.0.0.1/netsentinel_test'   # ★テスト専用の DB。テストは中のテーブルを DROP する
python -m pytest tests/unit/test_storage_*.py
```
未設定なら、PostgreSQL の分は skip される。

## 検証

- **契約テスト**: 同じテストを メモリ / SQLite(メモリ・ファイル)/ PostgreSQL に当てる。さらに、メモリ実装と SQL 実装に**同じランダムな操作列**を与えて結果を比べる差分テスト(独立した 2 実装が互いの検算になる)。
- **マイグレーション**: チェックサム改ざん・新しすぎるスキーマ・欠番・途中失敗の巻き戻し。
- **書き込み**: 仮の時計でバックオフを検証。キューの上限、再試行の順序保存、不正な行の二分割、DB が固まっても呼び出し側が待たないこと。本物の FlowTable に繋ぎ、別の exporter が受け取った記録と DB の内容が**完全に一致**すること。
- **サービス**: pcap の取り込みで、DB の内容が FlowTable を直接通した結果と一致・通信量の合計が総数と一致。実際の agent(IPC)を使い、**agent を止めて起動し直しても取り込みが続き、「見えていなかった区間」がイベントに残る**こと。agent より先に core を起動。SIGTERM。DB が起動時に落ちている/実行中に落ちる/スキーマが新しすぎる。
- **配布物**: `deploy/netsentinel.toml` が組み込みの例と一致、ユニットの権限・終了コード 78・watchdog、`systemd-analyze verify`。
- **ミューテーション**: 約 100 個の変異(境界値・比較の向き・バックオフ上限・再試行順序・トランザクション開始・再接続の諦め判定・保存期間の削除条件など)を入れて、テストが落ちるかを確認。
  生き残ったのは、結果が変わらない等価な変異だけ(例: ログ文言、同じ値を返す冗長な分岐)。本物の穴だった箇所には、その場でテストを足した。

## API(Step 10)

`[api] enabled = true` で、同じプロセスに**読み取り専用の API + WebSocket**が付く(既定は無効。ループバックだけ・root では起動しない)。
トークンの作り方・エンドポイント・防御は **`docs/api.md`**。停止のときは、最初に API を止め(クライアントへ 1001)、そのあと保存へ進む。ダッシュボード(ブラウザ用の画面)は **`docs/ui.md`**(`[api] ui = false` で配らない)。

## 資源の監視と負荷試験(Step 12)

`/api/v1/status` とスナップショットの `service.process` に、自プロセスの RSS・ピーク RSS・CPU 秒/率・スレッド数・fd 数が載る(`service/procstats.py`)。
長時間運転の観測と判定は `netsentinel soak`、解析の速さとメモリの試験は `netsentinel bench`(**`docs/loadtest.md`**)。

`Service` は動いている間だけ、Python のスレッド切り替え間隔を 5 ms → 1 ms にする(終了時に元へ戻す)。解析スレッドが全力で走っていても、
API の応答が 0.3〜0.9 秒かかっていたのが約 0.06 秒になり、取り込み速度は変わらなかった(`docs/performance.md`)。

## pcap の取り込みは 1 行も失わない

ライブ監視では、DB が詰まったときに**メモリを守るため捨てて数える**(`overflow="drop"`)。一方、pcap の取り込み(`netsentinel run --pcap`)は
オフライン作業なので、捨てると結果が黙って欠ける。そこで取り込み時だけ `overflow="block"` にして、キューが満杯なら書き込みが追いつくまで待つ
(`block_timeout_s` = 30 秒を超えたら、固まらないよう捨てて数える)。
きっかけは測定で見つかった不具合: 30 万パケット・約 5.7 万フローの pcap で、終了時に FlowTable が残りの全フローを一度に出す(SHUTDOWN)ため、
上限 5 万件のキューが溢れ、約 5,000 件を失っていた(`lost` に数えられていたので気づけた)。修正後は `lost=0`・5.7 万件すべて保存。

## 対応(Step 14)

`[response] mode = "off"`(既定)以外にすると、検知のアラートが `ResponseManager` に渡り、提案 → (承認)→ 適用の状態機械が動く。
nftables を触るのは、別プロセスの **responder**(CAP_NET_ADMIN だけ。`deploy/netsentinel-responder.service`)で、core は特権を持たないまま。
`approve` / `auto` は永続の保存先が要る。pcap の再生は常に `dry_run`。`/api/v1/status` の `response`(モード・responder との接続・件数)と、
健全性の `disabled_components`(`response:responder_unreachable`)で状態が見える。停止のとき、キューに残ったアラートは**提案として記録する(適用はしない)**。
全体は **`docs/response.md`**。

誤検知の規則(Step 22。`netsentinel suppress`)は、同じ DB に置き、サービスが 30 秒ごとに読んで検知エンジンに反映する(`docs/detect.md`)。スナップショットの `alerts`(検知の統計)に `suppressed_fp`(規則で出さなかった数)と `suppression_rules`(いま効いている規則の数)が出る。

## 既知の制限

- **同じ DB に対して `netsentinel run` を 2 つ同時に動かさない**(起動時に、終了が記録されていない run を `unclean` にするため、もう一方の run を誤って閉じる)。
- grace を過ぎて届いたパケットは、DB の通信量には入らない(メモリ上の統計には入る)。
- 設定の再読み込み(SIGHUP)は未対応。変更したら再起動する。
- `db status` の件数は `COUNT(*)`(フローが数百万行になると PostgreSQL では遅い。必要になったら概算に変える)。
- **ペイロードは保存しない**(設計の既定)。何を保存するかは `docs/storage.md` の 2。
