# Step 8: 統計(Statistics)と `netsentinel live`

```
Pipeline ─▶ AnalysisSink ─▶ FlowTable      ─┐
                          ├▶ TrafficStats   ├─ snapshot()  ─▶ 画面 / JSON(将来: API・DB)
                          └▶ DnsStats       ┘
 agent / pcap                                  HealthMonitor ◀─ 各層の累積カウンタ(取りこぼし・エラー)
```

`stats` パッケージは core と analysis(DNS のパーサ)にしか依存しない。pipeline / flow / ipc は知らない
(`tests/unit/test_architecture.py` で固定)。各層のカウンタを集めて健全性を判定するのは、組み立て役の `cli/live.py`。

## 1. 時間バケット(`TrafficStats`)

| 持つもの | 数 | 中身 |
|---|---|---|
| 1 秒バケット | 最大 `keep_seconds`(600) | 17 個のカウンタ(向き IN/OUT/他 × パケット・バイト、TCP/UDP/ICMP/他の IP/非 IP × パケット・バイト、異常なパケット) |
| 1 分バケット | 最大 `keep_minutes`(1440 = 24 時間) | 1 秒バケットが保持期間を過ぎたときに足し込む(ロールアップ) |

- ホットパスが更新するのは「いまの 1 秒バケット」だけ。1 分の値は「1 分バケット + まだ残っている 1 秒バケット」を表示のときに合わせる。
  どの時点でも合計は正確で、別に数えた合計と食い違う余地がない。
- 時間は**パケットの時刻**(pcap の再生でも同じ結果)。実時間で動かすときは `tick(now_ns)` を呼ぶ(`live` が 1 秒ごとに呼ぶ)。
- 保存則: `totals.packets + late_dropped + ignored_loopback_dup == packets_seen`。
  1 分バケットの保持期間(24 時間)より古い時刻のパケット(時計が大きく戻った)だけ `late_dropped` に数えて捨てる。
  それより新しい遅れたパケットは、そのパケットの秒(または分)のバケットに入る。
- バイト数は `wire_len`(Ethernet ヘッダを含む線上の長さ)。snaplen には影響されない。
- 表示用の時系列は「**終わった**バケットだけ」(途中の秒は、速度を低く見せるので含めない)。空の秒は 0 で埋める(グラフに穴が空かない)。
- `loopback_ifindexes` を渡すと lo の IN 側の複製を数えない(FlowTable と同じ。`live -i lo` は自動)。

## 2. 上限付き Top-N(`BoundedCounter` / `WindowedTop`)

「どのホスト・どのドメインが多いか」は、キーの種類を攻撃者が増やせる集計(送信元を偽装した flood、ランダムサブドメイン攻撃)。
素朴な dict ではメモリが尽きるので、**種類の数に上限**を置き、**誤差を数字で返す**。

- `BoundedCounter(capacity)`: 種類が `2×capacity` を超えたら、多い方の `capacity` 個だけ残し、落とした中の最大値を `floor` にする。
  刈り込み後に現れたキーは `floor` から数え始め、その `floor` を `error` として覚える。
  - 保証: 保持しているキーは `count - error ≤ 真の値 ≤ count`。保持していないキーの真の値は `floor` 以下。
  - 種類が `2×capacity` 以下のうちは `floor = 0`、`error = 0` で、**結果は正確**(家庭 LAN の通常時はこちら)。
- `WindowedTop`: 時間の刻み(既定 10 秒 × 6 本 = 直近 60 秒)ごとに BoundedCounter を持ち、古いものを捨てる。
  窓をまたぐ合計でも上の保証を保つ(そのバケットで見ていないキーには、そのバケットの `floor` を足す)。
  過去の時刻のイベントは最新のバケットに入れる(失わない。窓のずれは最大 1 バケット)。
- 画面では `error` があるものに `≤`(「最大でこの値」)を付ける。
- 次元: 送信バイトの多いホスト、受信バイトの多いホスト、よく引かれる DNS 名、NXDOMAIN の多い DNS 名。
  大きいフローは `FlowTable.top(n, by)`(`bytes` / `packets` / `syn`)。全フローの記録を作らず、`heapq` で上位 n 件だけ記録にする
  (`snapshot()` 比で約 6 倍速い。ただし全フローの走査は残るので、5 万本で約 60 ms。`live` は大きい表では間引く: 5 節)。
- メモリの目安: 送信元 30 万種の flood を流しても、追加メモリは約 8 MiB(上位集計 2 本 × 6 バケット × 最大 1025 件)で頭打ち。

## 3. DNS 統計(`DnsStats`)

UDP/53 の問い合わせ数・応答数・NXDOMAIN・SERVFAIL、直近の窓での数、名前の上位。Step 10 の DNS 異常検知(DGA・トンネリング)の材料。

- 名前は小文字にそろえて数える(0x20 ビットのランダム大文字化で別の名前に割れない)。
- 名前は攻撃者が決められる。`parse_dns` が制御文字・`.`・`\` をエスケープ済みで、画面側でも `safe_text` を通す(二重に防ぐ)。
  **API / UI に出すときは HTML エスケープも必ず行う。**
- DNS として読めないもの(12 バイト未満、フラグメント化)は `undecodable`。読むのは先頭 1500 バイトまで。
- 対象外: TCP 上の DNS(再構築が必要)、mDNS(`ports=(53, 5353)` で追加できる)。

## 4. 健全性(`HealthMonitor`)

セキュリティ監視で一番まずいのは**見えていないことに気づかない**こと。各層の累積カウンタ(`HealthSample`)から、
直近 `window_s`(30 秒)の増分で OK / WARN / CRITICAL を理由つきで判定する(昔の取りこぼしがいつまでも警告を出さず、画面がちらつかない)。
起動からの合計は `total_drops` で別に出す。最初の評価は基準になるだけ(agent が何日も動いていても、接続した瞬間に昔の累計で警告しない)。

| code | レベル | 条件 |
|---|---|---|
| `capture_down` | CRITICAL | 取り込めていない(agent に未接続、または通信が切れた) |
| `drops` | WARN / CRITICAL | 直近に取りこぼし(カーネル + agent + core キュー)。率 1% 以上で CRITICAL |
| `lost_batches` | CRITICAL | agent からのバッチが届いていない(フレーム数は不明) |
| `internal_errors` | CRITICAL | 解析器の内部エラー(不具合。本来 0) |
| `disabled` | CRITICAL | 失敗が続いて外された部品(sink / consumer / exporter) |
| `component_errors` | WARN | 部品が例外を出した |
| `flow_table_full` / `flow_evictions` | WARN | フロー表が 90% 以上 / 追い出しが起きた(大量の接続、攻撃の可能性) |
| `late_packets` | WARN | 統計が時計の戻りで数えられなかったパケット |
| `silent` | WARN | 取り込み中なのに 30 秒以上 1 パケットも来ない(設定の誤りかも。0 で無効) |

## 5. `netsentinel live`

```bash
# agent 経由(agent は別ターミナルで sudo 起動しておく。core 側は一般ユーザーのまま)
python -m netsentinel.cli.live -i eth0 -f "not port 22"
# pcap の再生(特権不要)。--speed 1 で記録と同じ速さ
python -m netsentinel.cli.live --pcap capture.pcapng --speed 1
# 非端末(ログ・他ツール): 1 回の更新 = 1 行
python -m netsentinel.cli.live -i eth0 --plain --interval 5
python -m netsentinel.cli.live -i eth0 --json | jq .health
# pip install -e . すると `netsentinel live ...` / `netsentinel pcap ...` でも呼べる
```

- 端末なら全画面(代替画面。Ctrl-C で戻り、最後の合計を残す)、端末でなければ自動で `--plain`。`--color auto|always|never`、`NO_COLOR` に従う。
- 速度は直近 5 秒の平均。スパークラインは直近の pkt/s(0 は空白、0 でなければ最低 `▁`)。
- 流れているとき(agent)は、1 秒ごとに壁時計で `tick` する(パケットが来なくてもフローが期限切れになり、窓が進む)。
  再生のときは壁時計を使わず、パケットの時刻だけで動く(再生の速さに依らず結果が同じ)。
- スレッド: パイプラインは別スレッド、表示はメインスレッド。FlowTable などはスレッド安全ではないので、`LockedConsumer` が
  「`on_packets` の間」と「表示が読む間」を同じ lock で分ける(読むのは 1 回数 ms)。
  大きいフローは、フローが 5000 本を超えたら 5 秒に 1 回だけ更新する(全フローの走査が約 60 ms かかるため)。
- agent が落ちたらそこまでの分を表示して終了コード 1(`capture_down` が CRITICAL)。agent の拒否・接続失敗・ファイル不在も 1 行のエラーで終了コード 1。
- 画面の文字列は端末の制御文字を `?` に置き換える(DNS 名などに ANSI エスケープ列を仕込まれても端末を操作されない)。

## 6. 検証したこと

- オラクル照合: 秒・分ごとの各カウンタを、実装を見ずに定義から数え直した値と、乱数の入力(順序の揺れ・遅れたパケット込み)で一致確認。
- 保存則・境界: 合計の保存、1 秒/1 分バケットの保持境界(ちょうどの秒・分)、24 時間を超える遅れ、時刻の大きなジャンプ、メモリの頭打ち。
- Top-N: 正確になる条件、誤差の保証(Zipf 乱数 8 シード)、flood 中も頻出キーが残る、窓の境界、同数の並びの決定性、`error` 辞書も刈り込まれる。
- 実カーネル(lo): 統計(時間集計)とフロー(5-tuple 集計)という独立な 2 つの集計が、同じ実トラフィックで**パケット数・バイト数とも一致**。
  loopback 指定なしでは正確に 2 倍。
- live: pcap 再生・agent(本物の AF_UNIX の IPC)の両方で、全フレームが数えられる / agent 死亡 / Ctrl-C / 解析の遅れによるキュー溢れが取りこぼしとして見える /
  壁時計での期限切れ / 引数エラー / 並行(3 つの読み手 + 書き手)で数が壊れない。
- 変異テスト: 統計・健全性・描画・live の約 130 か所を 1 つずつ壊し、テストが検出することを確認。生き残ったのは等価な変異だけ
  (到達しない冗長コードは削除して簡素化)。

## 7. 限界と次

- 上位ホストは IP のみ(ARP など非 IP はパケット数・バイト数には数えるが、ホストの集計には入れない)。IPv4 / IPv6 とも対象。
- 1 分バケットは**メモリ上**(再起動で消える)。永続化は Step 9 の PostgreSQL(`TrafficPoint` / `FlowRecord` がそのまま行になる形)。
- 家庭 LAN 規模(`docs/performance.md`)が対象。それを超える規模は Step 12 で複数プロセス化を検討する。
- 次: Step 9(TOML 設定、ログ統一、agent 再接続、PostgreSQL、保存期間)。先に API / UI の方針を決める(T9-0)。
