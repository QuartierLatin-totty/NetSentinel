# 負荷試験と長時間運転(Step 12)

2 つの道具があります。どちらも標準ライブラリだけで動き、結果は「合格 / 不合格」と理由で返ります。

| コマンド | 何を確かめるか | どこで動かすか |
|---|---|---|
| `netsentinel bench` | 解析パイプライン(フロー表・統計・DNS)の速さ、異常な入力でもメモリが増え続けないこと、フレームが 1 つも消えないこと | どこでも(特権不要・ネットワーク不要) |
| `netsentinel soak` | 動いているサービスを何時間も見張り、メモリ・fd・スレッド・取りこぼしの傾向を判定する | サービスを動かしている環境(WSL2 など) |

## `netsentinel bench`(合成トラフィックでの試験)

```
netsentinel bench                                  # 全シナリオを 30 万フレームずつ
netsentinel bench -s syn_flood -n 2000000 --max-flows 50000
netsentinel bench --json                           # 1 行 1 シナリオの JSON(記録・CI 用)
netsentinel bench --no-detect                      # 検知(Step 13)を外す。既定は本番と同じ検知あり。差が検知のコスト(docs/performance.md 3.5)
netsentinel bench -s saturate -n 4000000 --service # すべての上限を同時に埋めて、本物の Service(SQLite・API つき)で測る(Step 23)
netsentinel bench --profile small --max-rss-mb 150 # 小型プロファイルで測り、RSS のピークが 150 MB を超えたら不合格
```

Step 23 で足したオプション: `--service`(解析だけでなく、DB への保存・履歴・API を含む**本物の Service** に流す。常駐サービスの RSS に近い値になる。取り込み元だけを合成フレームに差し替えていて、
ほかは `netsentinel run --pcap` と同じコード)、`--profile {default,small}`(設定のプロファイル。`docs/install.md`)、`--max-rss-mb`(流し始めからの増加ではなく、**プロセス全体の RSS のピーク**の上限。v1 の基準の確認用)。

シナリオ(`src/netsentinel/loadtest/scenarios.py`。seed 固定で毎回同じ列):

| 名前 | 流すもの | 見ているもの |
|---|---|---|
| `steady` | 確立済みの TCP フロー 1,000 本にデータを巡回 | ホットパスの速さ。フロー数が増えないこと |
| `churn` | 短い TCP 接続が次々に生まれて終わる | フローの生成・期限切れ・出力 |
| `syn_flood` | 送信元を偽装した SYN だけが際限なく来る | 応答なしフローの上限(`max_unanswered`)と追い出し |
| `scan` | 1 つの送信元が多数のホスト・ポートへ SYN | 同上(ポートスキャン) |
| `dns_dga` | ランダムな名前の DNS 問い合わせ | DNS 統計・上位集計の上限 |
| `tls` | 短い TLS 接続。ClientHello は 1 パケット 70% / 2 分割 20% / 3 分割(最後が先に届く)10% | TLS の抽出(Step 19)の費用と、分割の並べ直し |
| `tls_flood` | 先頭だけで「続きがある」と宣言する偽の ClientHello が、送信元を偽装して来続ける | 並べ直しの上限(512 接続・4 MiB)が効いていること |
| `mixed` | `steady` / `churn` / `dns_dga` / `syn_flood` を 40:30:20:10 で混ぜる(TLS は含まない) | 現実に近い混在 |
| `saturate` | 確立済み 2.5 万本・偽装 SYN・5,000 台からの DNS・TLS・偽の ClientHello・短い接続・ポートスキャンを同時に(30:15:20:15:10:5:5) | **すべての上限を同時に埋めたときのメモリの最悪値**(200 万フレーム以上で上限に届く。400 万で頭打ちを確認) |

**仮想時間で何日ぶんも流す**: 時刻はパケットごとに `1/pps` 秒ずつ進むので、`--pps 5` なら 350 万フレームで約 8 日ぶんになる
(`netsentinel bench -s mixed -n 3500000 --pps 5`)。1 時間ごとの要約・基準線の窓・期限切れなど「時間で起きること」が何日ぶんも起きるので、
実時間では回せない 7 日の連続運転の、メモリが増え続けないかの確認に使う(実時間の 7 日は、`soak` を利用者の環境で)。

時刻は「仮想時間」です(1 フレームごとに `1/pps` 秒進む。既定 `--pps 2000`)。実時間とは関係なく、30 万フレームで 150 秒ぶんの時間が流れるので、期限切れ・統計の窓の動きも起きます。

**合格の条件**(1 つでも外れると `NG` と理由を出し、終了コード 1):

0. (Step 23)パイプラインの待ち行列は、バッチ数だけでなく**バイト数**でも上限がある(`[service] queue_mb`。bench は設定のプロファイルの値を使う)
1. 流したフレーム数 = 解析したパケット数、`frames_in == frames_out + frames_dropped`(1 つも消えない)
2. フロー数が `max_flows` 以下、応答なしフローが `max_unanswered` 以下(いつでも)
3. 流し始めからの RSS 増加が `--max-rss-growth-mb`(既定 200)以内
4. 後半の RSS が前半より `--max-rss-drift-mb`(既定 30)以上増えていない(増え続けている = リークの疑い)
5. 解析器の内部エラー・消費者のエラーが 0

各シナリオは**別プロセス**で動かします(前のシナリオの RSS が次の測定に混ざらないように)。

`pps` の列は「フレームを作る時間を除いた」解析の速さです。agent・IPC・DB は含みません(それらは `docs/performance.md`)。

## `netsentinel soak`(長時間運転)

稼働中のサービスの API(`/api/v1/snapshot`)を一定間隔で読み、CSV に記録し、最後に判定します。サービスの `/status` と WebSocket のスナップショットには、自プロセスの `service.process`(RSS・ピーク RSS・CPU 秒・CPU 率・スレッド数・fd 数)が載っています。

### WSL2 の実機での手順(T12-2)

1. **受信バッファの確認**(任意。リング方式では効かなくなったが、フォールバック時に効く):
   `sysctl net.core.rmem_max`
2. **agent を起動**(リングは既定で 16 MiB。`--ring-mb 0` で従来のソケット方式):
   `sudo python -m netsentinel.agent --allow eth0 --ring-mb 16`
   起動ログに `mmap 受信リング(TPACKET_V3, 16384 KiB)でキャプチャします` が出れば成功。`通常のソケット受信に切り替えます` が出たらリングを確保できていません(理由もログに出ます)。
3. **core を起動**(API を有効にしておく): `netsentinel run -c netsentinel.toml`(トークンは `netsentinel api token --write FILE`)
4. **観測を始める**(別の端末で。例: 24 時間、30 秒ごと):
   ```
   netsentinel soak --token-file FILE --duration 24h --interval 30s --csv soak.csv
   ```
   途中で Ctrl-C しても、そこまでの記録を判定します。記録だけ後で判定し直すこともできます: `netsentinel soak --analyze soak.csv`
5. **トラフィックを流す**: 普段どおり使うのが一番よい。それとは別に、一定の負荷が欲しければ(例)
   `while true; do curl -s -o /dev/null https://example.com; sleep 1; done`、`ping -i 0.2 1.1.1.1`
6. **見る**: 画面の 1 行が 1 回の記録です(RSS・CPU・fd・スレッド・取りこぼしの 3 つの内訳 `カーネル/agent/core`・フロー数・健全性)。

### 判定

| 観点 | 不合格になる条件(既定。`--max-*` と `--warmup` で変えられる) |
|---|---|
| メモリ | 暖機(既定 10 分)のあと、RSS の傾きが 10 MB/時間を超え**かつ**暖機後の増加が 30 MB を超える(両方。片方だけでは、ならし運転・GC の山で誤判定するため) |
| fd・スレッド | 暖機後に fd が 8 本、スレッドが 8 本より多く増えた |
| 取りこぼし | カーネル + agent + core キューの合計が、受信フレームの 0.1% を超える |
| 健全性 | `CRITICAL` になった記録がある |
| 可用性 | API が連続 3 回より多く応答しなかった / 最後に応答していなかった(サービスが落ちた可能性) |

「記録の間に 1 フレームも増えていない」は不合格ではなく**注意**として出ます(トラフィックが無いのか、キャプチャが止まっているのかは、この道具からは区別できないため)。

終了コード: 0 合格 / 1 不合格 / 2 使い方の誤り / 3 最初から API に接続できない。

## 道具そのものの検証

`tests/unit/test_loadtest.py`(合成フレームを実際の解析器に通して意味を確認・保存則・上限・DB 付きの Service での大量取り込み・取り込み中の API の応答)、`test_soak.py`(判定の境界値・CSV・実サービスへの観測)、`test_procstats.py`、`test_ring_engine.py`(lo の実カーネルでリングを検証)。変異テストで、判定の境界(`>` と `>=` など)も固定しています。
