# 検知(Step 13)

```
 AnalysisSink ──on_packets──▶ ┐                              ┌─▶ 保存(alerts テーブル)  … StorageWriter.add_alert
 FlowTable ────on_flow──────▶ ├─ DetectionEngine ── emit ────┼─▶ ログ(WARNING, netsentinel.detect)
 Service(1 秒ごと)──tick────▶ ┘  重複抑制・許可リスト・隔離   ├─▶ 直近のアラート(API / 画面)
                                  ├ port_scan  (フロー)     └─▶ 健全性(止まった検知器を表示)
                                  ├ syn_flood  (パケット)
                                  ├ dns        (パケット / UDP 53)
                                  ├ beacon     (フロー)
                                  └ bad_ip     (パケット + 一覧ファイル)
```

**検知は読み取り専用**です。通信を止めたり、何かを送ったりはしません(止める処理は Step 14 の Response で、別プロセス・既定無効)。
結果は「アラート」(疑わしい通信の記録)になり、保存・API・ダッシュボード・ログに出ます。**断定ではありません**(誤検知はありえます)。

`detect` パッケージは `core` と `analysis`(DNS パーサ)にだけ依存します(依存ルールのテストで検査)。

## 基盤

- **Alert**(`core/models/alert.py`): `ts_ns`(その通信の時刻。時計ではなく**パケット / フローの時刻**)、`detector`、`kind`、`severity`(LOW=1 / MEDIUM=2 / HIGH=3)、`src`、`dst`、`message`(日本語の理由)、`details`(根拠の辞書)。
- **DetectionEngine**: `PacketConsumer` と `FlowExporter` を兼ねる。Monitor が他の消費者と同じ lock の中で呼ぶ(検知器は 1 スレッドからしか呼ばれない)。
  終了時は、フロー表を閉じたあとに閉じる(終了で吐き出されるフローも検知に届く)。
- **重複の抑制**: `(検知器, 種類, 送信元, 宛先)` が同じアラートは、検知器ごとの `cooldown_s` の間 1 回だけ。抑制した数は次のアラートの `details.suppressed` に載る。
  **重大度が上がったときは cooldown 中でも出す**(例: ポートスキャン 15 ポートで MEDIUM、60 ポートで HIGH)。多数の相手を順に調べるスキャンは、相手ごとではなく送信元ごとに 1 件(`key_by_dst = False`)。
- **許可リスト**(`[detect] allowlist`): 送信元か宛先が一致するアラートは出さない(数だけ `suppressed_allowlist` に数える)。自分の脆弱性スキャナ・監視ツール用。
- **検知器の隔離**: 検知器の例外は検知器ごとに捕まえて数える。**連続 5 回失敗した検知器は外し**、健全性に `detect:<名前>` として出す(「見えていない」ことに気づけるように)。取り込みは止まらない。
- **メモリは有限**: すべての検知器の状態(送信元・宛先・名前・組)に上限があり、送信元を偽って増やされても増えない。冷却用の表・直近のアラートも上限つき。
- **内部 / 外部**: `[detect] home_nets`(空ならプライベートアドレス全般 = RFC 1918・リンクローカル・ULA 等)。

## 検知器

| 検知器 | 見るもの | 条件(既定) | 重大度 |
|---|---|---|---|
| `port_scan` | フロー: 応答のない TCP の「探り」(途中からでなく、ペイロード無し・10 パケット以下) | 60 秒に、同じ相手の違うポート 15 個以上(`vertical`)/ 同じポートを違う相手 15 台以上(`horizontal`) | 4 倍で HIGH、それ未満 MEDIUM |
| `syn_flood` | パケット: 純粋な SYN(`flags & 0x17 == 0x02`)の宛先ごとの毎秒の数 | 毎秒 200 以上が 3 秒続く。ひとつの送信元が多数のポートへ送るもの(= スキャン)は除く | 送信元 50 以上、または SYN/ACK の割合 50% 未満で HIGH |
| `dns` | パケット: UDP/53 | `nxdomain_burst`: 60 秒に NXDOMAIN 40 回以上(半分以上が違う名前)/ `odd_names`: 長い(120 文字超)またはランダムに見える長いラベル(40 文字以上・エントロピー 3.5 以上・ハイフンが少ない)が 10 回以上 / `query_flood`: 毎秒 200 以上が 3 秒続く | odd_names は 3 倍で HIGH |
| `beacon` | フロー: 内部 → 外部の同じ (アドレス, ポート, プロトコル) | 接続 10 回以上・間隔 10〜3600 秒・間隔のばらつき(MAD / 中央値)15% 以下。DNS・NTP・mDNS・DHCP・SSDP のポートは除外 | ばらつきが基準の 1/3 以下で MEDIUM、それ以外 LOW |
| `bad_ip` | パケット: 一覧ファイルのアドレス(IP / CIDR)との通信 | 一致したら。同じアドレスは 1 分に 1 回まで報告 | `outbound`(内部から始めた)HIGH / `inbound` LOW / `contact`(向きが分からない)MEDIUM |

既定値は **家庭の LAN で誤検知が出にくい側**に倒してあります(見逃しより、毎日の誤警報でアラートを見なくなる方が、監視としては危険)。

### port_scan
フローが終わった(または期限切れ・上限・終了で出力された)ときに、その送信元の「探り」を数える。**無応答のフローはタイムアウトの後にしか届かない**ので、検知は通信から最大で `[flow] unanswered_timeout_s`(既定 30 秒)遅れる。
多数のポートを使う通常の通信(BitTorrent など)は「違う相手の違うポート」なので、どちらの条件にも当たらない。**UDP のスキャンは対象外**(応答がないのが普通で、区別できない)。

### syn_flood
宛先 SYN cookie が有効で全部に応答する場合は、SYN/ACK の割合では区別できない(レートだけで判断する)。ループバックの二重取り込み(IN と OUT)は数えない。

### dns
UDP/53 のみ(TCP の DNS・DoH・DoT は見ない)。名前そのものは保存せず、アラートには短い例だけを載せる。
**限界**: 16 進数だけの短いラベルを使うトンネルや、短い名前でゆっくり運ぶものは見逃す。CDN などの長い正当な名前は `ignore_suffixes` で除ける。

### beacon
OS の更新確認・メールの定期取得・死活監視など、正当な周期通信も多い。**「疑い」として出し、許可リストとポートの除外で運用して調整する**。一度出したら、間隔の規則性が崩れるまで同じ組では出さない。

### bad_ip
一覧は**自分で用意したローカルファイルだけ**を、起動時に読む(ネットワークからは取得しない。**更新したら再起動**)。形式は 1 行 1 件の IP / CIDR で、`#` 以降はコメント、`1.2.3.0/24 ; メモ` のような行頭の語だけを読む。読み込みの安全策:
シンボリックリンクを追わない・通常のファイルだけ・誰でも書き込める状態のファイルは拒否・64 MiB まで・件数上限(`max_entries`)・読めない行は数えて報告・**全部読めないファイルは設定の誤りとして起動時にエラー**。
systemd のユニットは `ProtectHome=yes` なので、一覧は `/etc/netsentinel/` などに置く(例: `/etc/netsentinel/bad-ips.txt`、所有者 root・モード 0644)。どの一覧を使うかは利用者が決める(信頼できる配布元を選ぶ。検知のたびに外部へ問い合わせることはしない)。

## 設定

`netsentinel config example` の `[detect]`、`[detect.port_scan|syn_flood|dns|beacon|bad_ip]`、`[storage] store_alerts`、`[storage.retention] alerts_days`(既定 365 日・0 で消さない)。
未知のキー・型の違い・範囲外は、起動時に場所つきのエラーになる。`[detect] enabled = false` で、検知器そのものを作らない(コストゼロ)。

## しきい値の調整(`netsentinel detect`)

```
netsentinel detect pcap capture.pcapng -c netsentinel.toml          # この通信で、どのしきい値で、何が出るか
netsentinel detect pcap capture.pcapng -c netsentinel.toml --json   # 1 行 1 アラートの JSON
netsentinel detect check-list /etc/netsentinel/bad-ips.txt          # 一覧が読めるか(件数・読めなかった行)
```

手順: 普段の通信を `netsentinel pcap record` で録る → `detect pcap` で流す → 出た誤検知について、しきい値を上げるか許可リスト・除外ポートに足す → もう一度流して消えたことを確かめる。
保存も API も使わない(読み取り専用の確認)。

## 保存・API・画面

- **DB**: マイグレーション v2 で `alerts` テーブル(`ts_ns` に索引)。`netsentinel db migrate` で適用。runs の掃除は、アラートが参照している run を残す。
- **API**: `GET /api/v1/alerts?since&limit(≤1000)&detector&min_severity&addr`。DB があれば履歴(`source: "db"`)、無ければ起動してからのメモリ上のぶん(`"memory"`)、検知も保存も無効なら 404 `detect_disabled`。`/api/v1/storage` にも件数。スナップショットの `alerts`(統計と直近 20 件)。
- **画面**: 「アラート」タブ(期間・重大度で絞る)、概要の「検知」タイル・「最近のアラート」。アラートの文字列(メッセージ・根拠)にはパケット由来のものが入るので、**textContent だけ**で描き、制御文字・双方向制御は見える形にする(`docs/ui.md`)。
- **CLI**: `netsentinel db alerts [--since --limit --detector --min-severity --addr --json]`、`db purge --alerts-days`、`db status` に件数。
- **ログ**: アラートごとに `netsentinel.detect` の WARNING 1 行。

## 検証

| 観点 | テスト |
|---|---|
| 検知器ごとの境界値・状態の上限・偽造入力 | `test_detect_{portscan,synflood,dns,beacon,badip,netset}.py` |
| 重複抑制・許可リスト・隔離・上限 | `test_detect_engine.py` |
| 本物のフレーム(パーサ・フロー表・統計・検知)で、合成した攻撃 6 種が全部見つかり、ふつうの通信 25 分(3 つの乱数の種)では **0 件** | `test_detect_integration.py`(`detect_traffic.py`) |
| 保存の契約(メモリ / SQLite / PostgreSQL が同じ結果) | `test_storage_alerts.py`、writer・retention は `test_storage_writer.py` |
| 設定 / API / 画面(実ブラウザ・敵対的な文字列)/ サービス全体 / CLI | `test_config.py`、`test_api_alerts.py`、`test_ui_e2e.py`、`test_detect_service_cli.py` |
| 検知のコードを自動で壊してもテストが落ちるか(変異テスト) | 下の「変異テスト」 |

## 対応への接続(Step 14)

アラートは、`[response]` が有効なら `ResponseManager.on_alert` にも渡る(検知のホットパスでは、有界キューに積むだけで、ブロックしない)。
**`syn_flood` と `dns` は、送信元を偽装できるため、対応の対象にしない**。詳細は `docs/response.md`。

## 変異テスト

検知のコード(9 ファイル)に、機械的に壊しを入れ(比較の向き・境界の ±1・`and`/`or`・`not` の削除・数値定数・算術)、テストが落ちるかを調べた(411 個)。
1 回目は 128 個が生き残った(= 検知器の境界・内部の記帳・IN/OUT の非対称・上限ちょうどの確認が足りなかった)。これを 1 つずつ落ちるテストにして(`test_detect_boundaries.py`)、2 回・3 回と繰り返し、**397 個(96.6%)を検出**。
残る 14 個は、結果が変わらない書き換えだった: 値を後で上書きする初期値(`last = 0`)・`>` と `>=` が同じ結果になる箇所(最新時刻の更新)・範囲の結合の境界(含まれるかどうかは変わらない)・
読み込みの塊の大きさ(`1 << 20`)・空の行の扱いが 2 通りで同じになる箇所・観測できない上限の境界・DNS の解析バイト数 1500 の ±1。

## 限界(正直に)

- 検知は**ヒューリスティック**です。見逃しも誤検知もあります。**暗号化された通信の中身は見ません**(メタデータだけ)。
- WSL2(NAT)の `eth0` で見えるのは WSL 内の通信だけです。LAN 全体の検知には、ミラーポートなどで見える場所に置く必要があります。
- 一覧は自動更新しません。複数プロセス化していない(Step 12 の判断)ので、スキャンの集計は 1 プロセス内で完結します。
- 実際の通信でのしきい値の調整は、利用者の環境で `detect pcap` を使って行ってください(合成の通信で誤検知 0 でも、実環境で 0 とは限りません)。
