# NetSentinel ロードマップ(Step 23 完了時点)

## 完了
Step 1〜5: 共通モデル / インターフェース列挙 / AF_PACKET / BPF / agent + IPC(特権分離)/ pcap 入出力 / Pipeline / pcaptool。
Step 6: パケット解析(`summarize` / `dissect` / 自前 DNS パーサ / `AnalysisSink` / `pcaptool show・detail・dns`)→ `docs/analysis.md`。
Step 7: フロー解析(`FlowTable` / `FlowRecord` / TCP 状態推定 / タイムアウト / 上限 / `pcaptool flows`)→ `docs/flow.md`。
Step 8: 統計(時間バケット / 上限付き Top-N / DNS 統計 / 健全性 / `netsentinel live`)→ `docs/stats-and-live.md`。
Step 9: サービス化(TOML 設定 / ログ統一 / agent 再接続 / Repository(メモリ・SQLite・PostgreSQL)+ マイグレーション / 保存期間 / `netsentinel run` / systemd)→ `docs/service.md`。
Step 10: API + WebSocket(読み取り専用・ループバックのみ・トークン・Origin / Host 検査・1Hz のスナップショット・履歴の検索)→ `docs/api.md`。
Step 11: ダッシュボード(概要 / 履歴 / フロー検索。標準ライブラリ + 素の HTML/JS・CSP + Trusted Types・textContent だけ・実ブラウザで検証)→ `docs/ui.md`。
Step 12: 統合テストと性能(mmap 受信リング・負荷試験 `netsentinel bench`・長時間観測 `netsentinel soak`・資源監視・GIL 切り替え間隔・複数プロセス化の判断)→ `docs/loadtest.md`、`docs/performance.md`。
Step 13: 検知(ポートスキャン / SYN flood / DNS 異常 / ビーコニング / 悪性 IP。重複抑制・許可リスト・検知器の隔離・`alerts` の保存・API・画面・`netsentinel detect`・変異テスト)→ `docs/detect.md`。
Step 14: 対応(nftables による期限つきの遮断。既定 off → dry_run → approve → auto。CAP_NET_ADMIN だけの別プロセス responder・自己ロックアウト防止・TTL(カーネルの set timeout)・監査ログ・`netsentinel response`・API/画面は読み取り専用・変異テスト)→ `docs/response.md`。

Step 15: 検知の入力と評価の土台(監視時の snaplen の既定を 2048 に・切れて読めなかった入力の計数と健全性の警告 `truncated_input`・`netsentinel detect eval`・`detect pcap --snaplen`)→ `docs/detect.md`、`docs/performance.md` 3.6。
Step 16: 検知の共通基盤(アラートに確信度・対象・標準の根拠 `evidence`・DB v4・画面の根拠表示・DNS を 1 回だけ読む `DnsEvent` / `DnsEventSource`・内部ホストごとの集計 `FeatureAggregator`(測るだけ・上限つき・合成可能))→ `docs/detect.md`「重大度・確信度・根拠」「共通の入力と集計」。
Step 17: 挙動による検知 第1弾(外部への大量接続 `fanout`・接続の拒否の急増と SSH などへの短い接続の多発 `conn_fail`・送信量の急増 `volume`・長時間の外部接続 `long_conn`(既定は無効)・形のおかしいパケット / UDP スキャン `odd_packets`。FeatureAggregator をエンジンに接続)→ `docs/detect.md`「挙動による検知」、`docs/performance.md` 3.7。
Step 18: 「初めて」の記録と基準線(ホストごとの初めての相手・ポート・DNS 名の記録(DB v5 で保存。再起動をまたぐ)・学習期間 48 時間・他の検知の確信度への反映(`details.novelty`。単独では通知しない)・1 時間ごとの送信量 / 接続先数の中央値と MAD による逸脱の検知 `baseline`)→ `docs/detect.md`「「初めて」と基準線」、`docs/performance.md` 3.8。
Step 19: TLS ClientHello の抽出(1 パケットは状態なし・分割だけ上限つき(8 KiB・512 接続・4 MiB・5 秒・順序外 4 個)で先頭を並べ直す・SNI / ALPN / 版 / 暗号スイート / 拡張 / groups / 署名方式 / ECH の有無・読めなかった理由つきの `TlsEvent`・健全性 `tls_truncated` / `tls_missed`・画面の TLS タイル・`pcaptool tls`・bench `tls` / `tls_flood`)→ `docs/tls.md`、`docs/performance.md` 3.9。
Step 20: JA4(TLS クライアントの指紋。**JA4 だけを採用し JA4+ は使わない**)の生成(`analysis/ja4.py`。仕様の例・独立実装・実録画・FoxIO の公開テストデータと一致)・(ホスト, JA4, SNI, 宛先)の記録(DB v6 `tls_seen`・上限つき・再起動をまたぐ)・`ja4` 検知器(`ja4_new` / `ja4_diverse` / `ja4_known` / `legacy_tls`。LOW 中心・JA4 だけで悪性と言わない・自動の対応なし)・`GET /api/v1/tls` と画面の「TLS」タブ・bench `--no-ja4`)→ `docs/tls.md`「JA4」、`docs/performance.md` 3.10。
Step 21: DNS の強化と、通信周期の拡張(`dns_domain`: 登録ドメイン単位のトンネル検知と DGA らしさ(ランダムさの判定は英単語 4.4 万語で誤判定 0.5%・合成 DGA の 81〜99% を検出)・`dns_server`: 初めての外部 DNS サーバー / 想定外のサーバー(`expected_servers`)/ DoT / DoH(既知の事業者の SNI)・`bad_name`: 自分の一覧の悪性ドメインを DNS の問い合わせ・SNI で照合・`beacon`: SNI ごとの組と送信サイズのそろい具合。履歴に `dnssrv` / `dns`、`DnsEvent.qtype`、安全な一覧読み込みの共通化 `detect/listfile.py`。**どれも自動の対応なし**(`beacon` の `tcp_sni` も遮断の提案にしない)。Public Suffix List は使わない)→ `docs/detect.md`「DNS の強化と、通信周期の拡張」、`docs/performance.md` 3.11。

Step 22: 相関・ホストの危険度順・誤検知の記録と抑止・可視化(同じホストの検知を時間で 1 件の incident にまとめ、段階は最初に現れた順に並べるだけ。危険度は「調べる順番」の点数で確率ではなく、内訳を必ず付ける。誤検知は CLI(`netsentinel suppress add|list|end`)だけで期限つきに記録し、記録した規則に当てはまるアラートを出さない方向にしか働かない(DB v7 `suppressions`)= **遮断は増えない・自動の対応なし**。API は読み取りのまま `/incidents` `/hosts` `/host` `/new` `/suppressions` とアラート検索(kind・text)、画面に「ホスト」タブ。api は detect を知らない依存ルールを維持し、計算は注入)→ `docs/detect.md`「相関・危険度順・誤検知の抑止」、`docs/api.md`、`docs/ui.md`。

Step 23: 安定性と小型プロファイル(製品ゴール v1 の仕上げ。検知の中身は変えない)。解析待ちキューに**バイト数の上限**(`[service] queue_mb` 既定 16。それまでは最悪 100 MB 超)、既定の上限を見直し(`max_flows` 5 万・DB 待ち 2 万行など)、**小型プロファイル**(`netsentinel config example --profile small`)、本物の Service で測る `netsentinel bench --service` と、すべての上限を同時に埋める `saturate`、DB 停止・偽装フレーム・再起動の耐性の試験、systemd の `MemoryMax`、導入手順 `docs/install.md`。実際の agent + core の実測: 既定 92 MB・小型 76 MB。**すべての上限を同時に埋めた理論上の最悪は約 265 MB で、基準の 250 MB を約 15 MB 超える**。→ `docs/install.md`、`docs/performance.md` 3.12、`docs/loadtest.md`。

## 合意した決定
| 項目 | 決定 | 影響 |
|---|---|---|
| DNS など | **自前実装(標準ライブラリのみ)**。HTTP/TLS メタデータは必要になった時点で dpkt を再検討 | core は引き続き依存ゼロ。圧縮ポインタのループ等をファジングで検証 |
| 保存先 | **最初から PostgreSQL** | この開発環境に PostgreSQL サーバがないため、PG 実装の実機テストは利用者の環境で実行(`NETSENTINEL_TEST_PG_DSN` を設定すると走り、未設定なら skip)。ロジックは Repository の Protocol とインメモリ実装で、こちらで全部検証する |
| API / UI | **標準ライブラリ + 素の HTML/JS**(Step 10/11) | 依存を増やさず、ビルド不要。127.0.0.1・トークン・Origin 検査 |

## 今後
| Step | 内容 |
|---|---|
| 6 | ✅ 完了 — Packet Analysis(`docs/analysis.md`) |
| 7 | ✅ 完了 — Flow Analysis(`docs/flow.md`) |
| 8 | ✅ 完了 — Statistics + `netsentinel live`(`docs/stats-and-live.md`) |
| 9 | ✅ 完了 — サービス化(`docs/service.md`) |
| 10 | ✅ 完了 — API + WebSocket(`docs/api.md`) |
| 11 | ✅ 完了 — ダッシュボード(`docs/ui.md`) |
| 12 | ✅ 完了 — 統合テストと性能(`docs/loadtest.md`)。複数プロセス化は測定の結果「今は不要」(見直す条件は `docs/performance.md`)。実機(WSL2)での長時間運転は利用者の環境で |
| 13 | ✅ 完了 — 検知(`docs/detect.md`)。しきい値は家庭 LAN で誤検知が出にくい側。実際の通信での調整は利用者の環境で(`netsentinel detect pcap`)。悪性 IP の一覧は利用者が選ぶ |
| 14 | ✅ 完了 — 対応(`docs/response.md`)。既定は off。実 nft は隔離した名前空間で検証済み(実パケットの遮断まで)。**WSL2 の実機・systemd での起動は利用者の環境で**(まず `dry_run`) |
| 15 | ✅ 完了 — 検知の入力と評価の土台(`docs/detect.md`) |
| 16 | ✅ 完了 — 検知の共通基盤(`docs/detect.md`)。FeatureAggregator は Monitor にまだ接続していない(Step 17 の検知と一緒に接続) |
| 17 | ✅ 完了 — 挙動による検知 第1弾(`docs/detect.md`)。しきい値は固定。普段との比較は Step 18 |
| 18 | ✅ 完了 — 「初めて」の記録と基準線(`docs/detect.md`)。時間帯は見ない。外から来た相手の「初めて」は見ない |
| 19 | ✅ 完了 — TLS ClientHello の抽出(`docs/tls.md`)。取り出すだけで、単独ではアラートを出さない。QUIC は読まない |
| 20 | ✅ 完了 — JA4(`docs/tls.md`)。JA4+ の他の指紋は使わない。QUIC の JA4(q)は Step 24。実際の通信での出る頻度・FoxIO の Wireshark プラグインとの突き合わせは利用者の環境で |
| 21 | ✅ 完了 — DNS の強化と、通信周期の拡張(`docs/detect.md`)。登録ドメインは簡易判定(PSL なし)・辞書型の DGA は見抜けない・DoT / DoH は利用の事実だけ。実際の通信での誤検知の頻度とドメイン一覧の運用は利用者の環境で |
| 22 | ✅ 完了 — 相関(incident)・危険度順(内訳つき)・誤検知の期限つき抑止(CLI のみ)・「ホスト」画面(`docs/detect.md`)。点数の係数は合成データでの確認のみで未調整・規則の反映は最大 30 秒遅れ・PostgreSQL の v7 移行は未確認。実際の通信での妥当性は利用者の環境で |
| 23 | ✅ 完了 — 安定性と小型プロファイル(`docs/install.md`)。実時間 7 日の soak・実 NIC・PostgreSQL での RSS は利用者の環境で。理論上の最悪(約 265 MB)は基準を約 15 MB 超える |
| 24〜26 | QUIC Initial と JA4(q) / 平文 HTTP / LAN センサー向け(条件付き) |
| 27〜31 | 後回し: 処理効率・並列化、統計的異常検知と ML(以前の Step 15)、Rust、マルチキュー / NUMA / AF_XDP |

## 横断
- 監視対象の通信は攻撃者が作れる前提: パーサは例外を出さず、メモリを無制限に使わず、毎回ファジング。
- WSL2(NAT)の `eth0` に見えるのは WSL 内の通信だけ(Windows 側の通信は見えない)。
- **利用者の環境での確認(Step 12 から)**: WSL2 で `netsentinel soak` による長時間運転(`docs/loadtest.md`)、`sysctl net.core.rmem_max`、agent 起動ログがリング(`mmap 受信リング`)かソケットへの切り替えか。
- **利用者の環境での確認(Step 13 から)**: ① 普段の通信を録って `netsentinel detect pcap` で誤検知を確認しながらしきい値・許可リストを調整、② 悪性 IP の一覧(信頼できる配布元)を選び `/etc/netsentinel/` に置く(`netsentinel detect check-list`)、③ 検知を入れた状態での `netsentinel soak`(CPU・取りこぼし)。
- **利用者の環境での確認(Step 14 から)**: ① WSL のカーネルで `sudo nft list ruleset` が動くか(T14-0)、② `mode = "dry_run"` で数日、提案(`netsentinel response list`)を眺めて `protect` を調整、③ responder を起動して手動の遮断・`flush` を試す(自分が SSH で入る端末は必ず `--protect` に)、④ approve で運用し、誤検知が十分に少ないルールだけを auto にするか決める。
