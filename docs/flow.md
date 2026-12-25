# フロー解析(Step 7)

```
 Pipeline ─▶ AnalysisSink ─▶ summarize ─▶ PacketSummary ─▶ FlowTable(PacketConsumer) ─▶ FlowExporter(DB / 統計 / 検知 / ファイル)
                                                              │
                                                              └─ snapshot() … いま続いているフロー(UI・統計が定期的に読む)
```

`flow` パッケージは **core にだけ依存**する(依存ルールのテストで検査)。入力は `PacketSummary` だけで、パーサも pcap も知らない。
`FlowRecord` / `TcpState` / `EndReason` / `FlowExporter` は core にあるので、DB や API は `flow` を import せずに使える。

## フローとは

**正規化した 5-tuple + VLAN** が同じパケットの、時間的にまとまった集まり。

- キー: `(IP バージョン, プロトコル, VLAN, 小さい側のアドレス:ポート, 大きい側のアドレス:ポート)`。どちら向きのパケットも同じフローになる。
- ポートの無いプロトコル(ICMP など)や、読めなかったパケット(切れた TCP ヘッダ、後続フラグメント)はポート 0 のキーになる。
  後続フラグメントは先頭フラグメントと別のフローとして数える(ポートが無いので結び付けられない。`anomalous_packets` に数える)。
- **client / server**: 最初に通信を始めた側が client。TCP は SYN を送った側。SYN/ACK を先に見たなら、その送り手が server。
  SYN を見ていない(途中から観測した)TCP は、最初に見た送り手を client と**推定**し、`midstream=True` を付ける。
- IP 以外(ARP など)はフローにしない(`ignored_non_ip` に数える)。ARP の異常は検知側が `PacketSummary` を直接見る。

## `FlowRecord`(出力)

| 区分 | フィールド |
|---|---|
| 識別 | `flow_id`(連番)、`segment`(長いフローを区切るたびに +1)、`ip_version`、`proto`、`vlan`、`client_addr/port`、`server_addr/port` |
| 時刻 | `start_ns`、`end_ns`(その segment の最初/最後のパケット) |
| 量 | `c2s_*` / `s2c_*` の `packets`、`bytes`(wire_len の合計)、`payload`(IP 長から求めた L4 ペイロード。snaplen に依らない) |
| TCP | `c2s/s2c_tcp_flags`(方向ごとの OR)、`syn_count`(ACK なしの SYN)、`fin_count`、`rst_count`、`tcp_state`、`midstream` |
| 状態 | `answered`(server 側のパケットを 1 つでも見た)、`anomalous_packets`(切れ/不正/フラグメント)、`end_reason`(`snapshot()` では None) |

`to_dict()` は JSON 化できる辞書(アドレスは文字列、列挙型は名前)。`JsonLinesExporter` と `pcaptool flows --json` が使う。

## TCP の状態(観測からの推定)

```
 (SYN)            SYN_SENT ──server の SYN/ACK──▶ SYN_RECEIVED ──client の ACK──▶ ESTABLISHED
 (SYN/ACK 先)       └────────── server の ACK(SYN/ACK を見逃した)─────────────────▲
 (途中から)  ───────────────────────────────────────────────────────────────────▶ ESTABLISHED (midstream)
 ESTABLISHED/他 ──片方向の FIN──▶ FIN_WAIT ──逆方向の FIN──▶ CLOSED
 どの状態でも RST ──▶ RESET           (CLOSED / RESET は「終わった」: 余韻 closed_linger の後に出力)
```

- FIN の再送(同じ向きの 2 回目)では閉じない。両方向の FIN で CLOSED。FIN の ACK までは待たない(推定であり、OS の状態機械ではない)。
- **終わったフローに SYN(ACK なし)が来たら**、または **ISN(SYN の seq)が前と違う SYN が来たら**、新しい接続としてフローを分ける
  (旧フローは `RESTART` で出力)。同じ ISN の SYN は再送とみなす(再起動しない)。SYN/ACK・SYN+RST では再起動しない。
- TCP ヘッダが読めたパケット(切れていない・後続フラグメントでない)だけが状態遷移に使われる。

## タイムアウト(すべて**パケットの時刻**で測る)

| 設定 | 既定 | 対象 | `end_reason` |
|---|---|---|---|
| `tcp_idle_timeout_s` | 300 | 応答のある TCP | `IDLE_TIMEOUT` |
| `other_idle_timeout_s` | 60 | 応答のある UDP / ICMP など | `IDLE_TIMEOUT` |
| `unanswered_timeout_s` | 30 | **応答を 1 つも見ていない**フロー(SYN だけ、UDP の一方通行)。スキャンの記録を早く手放す | `IDLE_TIMEOUT` |
| `closed_linger_s` | 10 | CLOSED / RESET の後。最後の ACK を同じフローに数える余韻 | `CLOSED` / `RESET` |
| `active_timeout_s` | 1800 | 続いているフローを区切って出力(フローは続き、`segment` が増える。カウンタは区切りでゼロに戻る) | `ACTIVE_TIMEOUT` |
| `sweep_interval_s` | 1 | 期限切れの確認の間隔 | |

- 期限は「ちょうどその時刻」で切れる(1 ナノ秒前では切れない。境界値をテストで固定)。
- 期限の確認(sweep)は `on_packets` の末尾で、パケット時刻が `sweep_interval_s` 進むたびに走る。LRU の先頭(最も古い側)から、
  最短のタイムアウトに達していない所で打ち切るので、フローが多くても普段は軽い。
- **実時間で動かすとき(`netsentinel live`)は、パケットが来ない間も `tick(now_ns)` を呼ぶ**こと(1 秒おきなど)。呼ばないと、静かなネットワークで
  フローが出力されない。`tick` は時計を戻さない。
- pcap の再生(`pcaptool flows`)は、最後に `close()` が残りを `SHUTDOWN` で出力する。

## メモリの上限(攻撃者が作れるものなので、必ず頭打ち)

| 設定 | 既定 | 役割 |
|---|---|---|
| `max_flows` | 50,000(Step 23 で 100,000 から下げた。小型は 20,000) | 全体の上限。満杯のとき、**最後に見た時刻が最も古いフロー**を追い出す(`EVICTED`) |
| `max_unanswered` | 25,000(小型は 10,000) | 応答の無いフローの上限。偽装した送信元からの SYN flood や UDP flood が、**成立した通信を追い出せない**ようにする |

2 本の LRU を持ち、フローは server 側のパケットを見た瞬間に「応答あり」へ移る(戻らない)。
追い出しの優先は ①応答の無い古い方(上限を超えたとき)、②全体が満杯なら応答ありの古い方。
→ SYN flood 5,000 件の最中でも、確立済みの 100 本は 1 本も追い出されず、数え続けられることをテストで確認している。

メモリ: 1 フローあたり約 **0.9 KB**(tracemalloc の実測。`max_flows` 50,000 で最大およそ 45 MB。100,000 に戻せば 90 MB)。
常時 100,000 本を持つ想定ではない(家庭 LAN なら数百〜数千)ので、小さな環境では `max_flows` を下げてよい。

## 保存則(テストで強制する不変条件)

受け付けたパケット・バイト・ペイロード・SYN/FIN/RST・異常パケットの数は、
**(出力済みの記録の合計) + (テーブルに残っているものの合計) に必ず一致**する。
さらに、記録を「向き付き 5-tuple」に戻して足し合わせると、単純な辞書で数えたオラクルと完全に一致する
(分割・追い出し・再起動・client/server の推定がどう働いても、数え落としも二重カウントも無い)。

## lo の注意(IN と OUT の 2 回見える)

lo では 1 つのパケットが OUT と IN の 2 回見える。`FlowConfig(loopback_ifindexes={lo の ifindex})` を指定すると、その IF の IN 側を捨てる
(`ignored_loopback_dup` に数える)。指定しないと、**正確に 2 倍**に数える(実カーネルのテストで確認)。
再送の SYN・FIN は同じ ISN・同じ向きなので、2 回数えても状態遷移は変わらない。
`pcaptool flows --loopback-iface lo` で同じことができる(**pcapng のみ**。classic pcap には方向の情報が無い。lo は pcapng で記録すること)。

## `pcaptool flows`

```
python -m netsentinel.cli.pcaptool flows capture.pcapng [-f "tcp port 443"] [--sort bytes|packets|duration|start] [-n 20]
        [--json] [--idle 120] [--active-timeout 600] [--loopback-iface lo]
```

1 行 1 フロー: `ID 開始時刻 継続時間 プロトコル client > server  →c2s のパケット/バイト ←s2c の…  TCP 状態 終了理由`(`?` は midstream)。
標準エラーに、終了理由の内訳・応答を見なかったフロー数・midstream 数・追い出し数を出す。

## 性能(この開発環境: Xeon 2.3GHz、Python 3.13、1 コア)

| 条件 | 速度 |
|---|---|
| 100 フロー(キャッシュに乗る) | 約 110 万パケット/秒(0.9 µs/件) |
| 10,000 フロー | 約 46 万パケット/秒(2.2 µs/件) |
| 100,000 フロー(`max_flows` 満杯近く) | 約 21 万パケット/秒(4.7 µs/件) |
| 全パケットが新しいフロー(SYN flood、追い出しあり) | 約 22 万パケット/秒 |
| ハンドシェイクの連続 | 約 38 万パケット/秒 |

解析(`summarize` 約 1.1 µs)と合わせても、80,000 fps の予算(1 パケット約 12 µs)に収まる(フロー 10,000 本で約 3.8 倍、100,000 本で約 2 倍の余裕)。
IPC の受信やキューの分は含まない。実機での余裕は Step 12 で測る。

## 検証

| 観点 | 方法 |
|---|---|
| 状態遷移・境界値 | 手組みの `PacketSummary` の系列で、各遷移・再起動・各タイムアウトの**ちょうどの時刻**(1 ns 前は出ない・その時刻で出る)を固定 |
| 保存則・オラクル | 120 通りのランダム負荷(時刻順/逆行あり、小さな上限、短いタイムアウト)で、保存則・向き付きオラクルとの一致・上限・内部構造の整合を、バッチごとに検査 |
| タイムアウトの不変条件 | 時刻順の負荷では、`tick` の直後に期限切れのフローが残らず、早すぎる出力も無い |
| SYN flood 耐性 | 確立済み 100 本 + 偽装 SYN 5,000 件: 上限を超えず、確立済みは追い出されず、数え続けられる |
| 実フレーム | 手組みの実フレーム → `AnalysisSink` → `FlowTable`、pcap → `Pipeline` → `FlowTable`(直接処理と一致) |
| 実カーネル(lo) | 200,000 バイトの TCP 接続が 1 フロー・`CLOSED`・`c2s_payload`=200,000(snaplen 128 でも)。lo の IN 側を捨てる/捨てない(正確に 2 倍) |
| 変異テスト | `flow/table.py`・`config.py` を 54 通り壊す → **53 通りでテストが失敗**。残り 1 通りは同値(`max_flows < 1` は直後の検査と重複) |

### 検証で分かった/直したこと

- `pcaptool flows` が `process()` を直接呼んでいたため、**期限切れの確認(sweep)が一度も走らず**、`--idle` が効かなかった。バッチ単位の `on_packets()` に直した(統合テストで検出)。
- 変異テストで、境界値(同じ ISN での再利用、ちょうどの時刻、時計の逆行、確立済みと応答なしが混在した満杯時の追い出し順、サーバ側 ACK でハンドシェイクが完了しないこと、
  後続 TCP フラグメントが状態遷移に使われないこと、sweep の周期)を見るテストが足りないと分かり、追加した。

## 既知の限界

- **時刻が逆行したパケット**があると、期限切れの出力が遅れることがある(LRU は「最後に更新した順」で、時刻順とは限らないため。カウントは正しい)。
  時刻順の入力では厳密に期限どおり。AF_PACKET のタイムスタンプはカーネルが付けるので、攻撃者は操作できない。
- **pcap の中に極端に未来の時刻のパケットが 1 つあると**、パケット時刻駆動のため、その時点で全フローが期限切れになる。
- **client / server の推定**: 途中から観測したフロー(`midstream`)は、最初に見た側を client とするだけ(ポート番号などの推測はしない)。
  SYN の同時オープン(両側が SYN)は、2 つ目の SYN を「新しい接続」として再起動する。
- UDP の一方向フロー(syslog、マルチキャストなど)は「応答なし」として、`max_unanswered` の枠と `unanswered_timeout_s`(30 秒)で扱う。
- 再送・RTT・ウィンドウの分析はしない(`PacketSummary` には seq/ack/window があるので、必要になれば消費者として追加できる)。
- ICMP はアドレスの組ごとに 1 フロー(echo の id は見ない)。トンネル・カプセル化の内側は見ない。

## 次の Step への引き継ぎ

- **Step 8(統計 / `netsentinel live`)**: `FlowTable.snapshot()` を 1 秒おきに読んで Top-N を作り、`tick(time.time_ns())` も同じループから呼ぶ。
  統計は `FlowExporter` としても受け取れる(終わったフローの集計)。lo を監視するときは `loopback_ifindexes` を設定する。
- **Step 13(検知)**: `syn_count` / `answered` / `tcp_state=SYN_SENT` の組(応答の無い SYN の多さ)がポートスキャン・SYN flood の材料。
  `EVICTED` と `ignored_*` の増加は、それ自体が異常の兆候。
- **Step 9(DB)**: `FlowRecord.to_dict()` の形がそのまま列になる。`flow_id` はプロセスの再起動で振り直されるので、DB のキーには `(start_ns, 5-tuple, segment)` を使う。
