# NetSentinel ロードマップ(Step 16 完了時点)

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
| 17〜23 | 挙動の検知 → 「初めて」の記録と基準線 → TLS ClientHello → JA4 → DNS 強化 → 相関・可視化 → 安定化(製品ゴール v1)。詳細は管理表(`NetSentinel_進捗と残作業.xlsx`)の「ロードマップ」 |
| 24〜26 | QUIC Initial と JA4(q) / 平文 HTTP / LAN センサー向け(条件付き) |
| 27〜31 | 後回し: 処理効率・並列化、統計的異常検知と ML(以前の Step 15)、Rust、マルチキュー / NUMA / AF_XDP |

## 横断
- 監視対象の通信は攻撃者が作れる前提: パーサは例外を出さず、メモリを無制限に使わず、毎回ファジング。
- WSL2(NAT)の `eth0` に見えるのは WSL 内の通信だけ(Windows 側の通信は見えない)。
- **利用者の環境での確認(Step 12 から)**: WSL2 で `netsentinel soak` による長時間運転(`docs/loadtest.md`)、`sysctl net.core.rmem_max`、agent 起動ログがリング(`mmap 受信リング`)かソケットへの切り替えか。
- **利用者の環境での確認(Step 13 から)**: ① 普段の通信を録って `netsentinel detect pcap` で誤検知を確認しながらしきい値・許可リストを調整、② 悪性 IP の一覧(信頼できる配布元)を選び `/etc/netsentinel/` に置く(`netsentinel detect check-list`)、③ 検知を入れた状態での `netsentinel soak`(CPU・取りこぼし)。
- **利用者の環境での確認(Step 14 から)**: ① WSL のカーネルで `sudo nft list ruleset` が動くか(T14-0)、② `mode = "dry_run"` で数日、提案(`netsentinel response list`)を眺めて `protect` を調整、③ responder を起動して手動の遮断・`flush` を試す(自分が SSH で入る端末は必ず `--protect` に)、④ approve で運用し、誤検知が十分に少ないルールだけを auto にするか決める。
