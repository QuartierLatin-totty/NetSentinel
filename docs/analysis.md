# パケット解析(Step 6)

```
 Pipeline ─▶ AnalysisSink ─▶ summarize(RawFrame) → PacketSummary ─▶ [Flow(7)] [統計(8)] [検知(13)] …
                                                                      (PacketConsumer: 生バイトもパーサも知らない)
 pcaptool show / detail / dns ─▶ dissect(RawFrame) → Packet(層ごとの詳細) / parse_dns(payload)
```

`analysis` パッケージは **core にだけ依存**する(`tests/unit/test_architecture.py` で検査。試しに bpf を import させると落ちる)。

## 2 段構え

| | `summarize()` | `dissect()` |
|---|---|---|
| 用途 | ホットパス(全パケット) | 人が 1 パケットを調べる(`pcaptool detail`)、テストの基準 |
| 戻り値 | `PacketSummary`(NamedTuple、27 フィールド、アドレスは packed bytes) | `Packet`(層のリスト + `.summary` + `.issues`) |
| 例外 | **出さない**。内部の例外は `F_MALFORMED｜F_INTERNAL_ERROR` の要約にして返す | 出さない |
| 実測(Xeon 2.3GHz, Python 3.13) | **約 1.1 µs/件(約 90 万件/秒)** | 約 8〜12 µs/件(約 9〜12 万件/秒) |

2 つは**独立に書いた別実装**で、`dissect(f).summary == summarize(f)` が**すべての入力で成り立つ**ことをテストが強制する
(コーパス、全ての切り詰め長、24,000 件の変異ファジング、4,000 件のランダムバイト、実カーネルが作ったパケット)。
片方だけ直すとテストが落ちるので、「速い方が静かに間違える」ことを防げる。

`PacketSummary` を NamedTuple にしたのは速度のため。実測で構築コストは **0.24 µs(NamedTuple)対 1.34 µs(frozen dataclass + slots)**。
NamedTuple は位置引数で作り、フィールド名で読める。

## `PacketSummary` のフィールド

`ts_ns, direction, ifindex, wire_len, cap_len, eth_src, eth_dst, vlan(-1=なし), ethertype, ip_version, src, dst, proto, ttl,
sport, dport, tcp_flags, tcp_seq, tcp_ack, tcp_window, payload_off, payload_len, icmp_type, icmp_code, arp_op, frag_offset, flags`

便利プロパティ: `src_ip` / `dst_ip`(文字列化。ホットパスでは使わない)、`is_ip`、`has_ports`、`is_fragment`、`is_anomalous`。

### `flags`(異常の種類。ビット OR)

| 定数 | 値 | 意味 |
|---|---|---|
| `F_TRUNCATED` | 1 | キャプチャ(snaplen)が、読みたいヘッダの途中で切れていた |
| `F_MALFORMED` | 2 | ヘッダの値が矛盾している(長さが実際より大きい、IHL < 20、TCP のデータオフセット < 20 …) |
| `F_FRAGMENT` | 4 | IP フラグメント(MF が立っている、またはオフセット ≠ 0) |
| `F_LATER_FRAGMENT` | 8 | 2 番目以降のフラグメント(L4 ヘッダを持たない → ポートなし) |
| `F_UNKNOWN_L3` | 16 | 解釈しない L3(802.3 LLC、未知の EtherType) |
| `F_LEN_FROM_WIRE` | 32 | IP 長が 0(TSO / ジャンボ)で、フレーム長から求めた |
| `F_INTERNAL_ERROR` | 64 | 解析器自身の不具合(本来は起きない。`AnalysisStats.internal_errors` が 0 以外なら調べる) |

## 方針(境界ケースの決め事。すべてテストで固定)

- **`payload_len` は IP の長さフィールドから求める**(キャプチャ長ではない)。snaplen で切られていても、Ethernet のパディングが付いていても、
  送ったバイト数の合計が合う(実カーネルのテストで、300,000 バイト送信 → `payload_len` の合計が 300,000、snaplen=128 でも)。
- L4 ヘッダが最小サイズに満たない → `F_TRUNCATED`、ポートなどの L4 値は **0**(切れたヘッダの値は使わない)、`payload_off`=0。
- `tot_len` / `plen` が実際のフレームより大きい → `F_MALFORMED`。IPv4 の `tot_len`=0 や IPv6 のジャンボは、フレーム長から求める(`F_LEN_FROM_WIRE`)。
- IPv6 拡張ヘッダは 0, 43, 44, 51, 60, 135, 139, 140 を最大 8 個まで辿る(9 個目で `F_MALFORMED`。検知回避・資源消費の手口への備え)。
  AH の長さ単位は `(len+2)*4`。**atomic fragment(オフセット 0 かつ M=0)はフラグメント扱いにしない**(RFC 6946)。
  連鎖が途中で切れた/不正なときの `proto` は「たどり着けた最後のヘッダの種別」。
- 後続フラグメントはポートを持たない(`has_ports` が False)。`payload_off != 0` は「L3 ペイロードの位置が分かる」の意味。
- VLAN は 0x8100 / 0x88A8 / 0x9100 を最大 4 段。`vlan` は最も外側の VID。
- ARP は IPv4-over-Ethernet のみ(`src`=spa、`dst`=tpa、`arp_op`)。
- TCP のデータオフセット < 20 は `F_MALFORMED`、ポートは残し、ヘッダ長 20 として扱う。UDP 長が不正 → `F_MALFORMED`、ペイロードは IP から。
- **チェックサム検証は `dissect` だけ**(`summarize` はしない)。パケットが完全で、フラグメントでないときだけ検証する。
  **送信パケットは NIC のチェックサムオフロードで未計算のことがあり、不一致は異常を意味しない**(表示にもそう注記する)。

## DNS パーサ(`analysis/dns.py`、標準ライブラリのみ)

DNS は「攻撃者が内容を決められる」データなので、次を守る。

| 脅威 | 対策 | テスト |
|---|---|---|
| 圧縮ポインタのループ | ポインタは**必ず今までに見たどの位置よりも前**を指す(前方・自己参照を拒否 → 構造上ループ不能)。さらに連鎖は 32 回まで | ループ・前方・自己参照・上限ぎりぎり/超過 |
| 長すぎる名前/ラベル | 名前 255 バイト、ラベル 63 バイト。予約済みのラベル種別(上位 2 ビットが 01/10)を拒否 | 境界値(255 は通り 256 は拒否) |
| 嘘の件数(65535 件と申告) | 件数は「残りバイトに収まる数」で検査し、1 メッセージで読む上限は 512 件 | 申告 65535×4、上限 512、最悪ケース(512 件 × 32 ジャンプ)が 0.5 秒未満 |
| 途中で切れた/RDATA 長の嘘 | 読めたところまでを返し、`complete=False` と `issues` に記録。例外は **12 バイト未満の `DnsError` だけ** | 全長での切り詰め、RDATA 長の超過、RDATA 外へ伸びる名前 |
| ログ/UI への制御文字・偽の区切りの持ち込み | RFC 4343 の表記: 印字可能 ASCII 以外は `\DDD`、ラベル内の `.` と `\` は `\` 付き | エスケープ、出力が印字可能 ASCII のみ |
| 大文字小文字 | **保持**(0x20 ビットによるランダム大文字化を観測できる) | 保持 |

対応: A / AAAA / NS / CNAME / PTR / MX / TXT / SOA / SRV、EDNS0 OPT(UDP サイズ、拡張 rcode、DO)。それ以外の型は生の RDATA を保持。
TLS の ClientHello は `parse_client_hello` / `TlsEventSource` で読む(`docs/tls.md`。`pcaptool tls`)。

**TCP 上の DNS は未対応**(TCP の再構築が必要。`pcaptool dns` は件数だけ報告する)。
**UI に出すときは、この文字列も HTML エスケープすること**(Step 11)。

解析速度: 問い合わせ 約 5 µs、A レコード 3 件の応答 約 16 µs。

## `AnalysisSink`

- `AnalysisSink(consumers, max_consumer_errors=5)`。バッチごとに `summarize` し、各 `PacketConsumer.on_packets(frames, summaries)` に渡す。
- 消費者が例外を出しても、他の消費者と解析は止めない。**連続 `max_consumer_errors` 回失敗した消費者は外す**(成功で連続回数はリセット)。
  同名クラスは `Name`, `Name#2` … で区別。`close()` は 1 回だけ全消費者を閉じ、失敗も数える。
- `stats()` → `AnalysisStats`(batches, packets, bytes(wire_len の合計), truncated, malformed, fragments, unknown_l3, internal_errors,
  consumer_errors, disabled_consumers)。
- 実測: 消費者なしで約 85 万パケット/秒、自明な消費者 1 つでも約 86 万パケット/秒(Pipeline のキューやスレッド切替は含まない)。
  → 家庭 LAN の想定(数万 fps)に対して 10 倍以上の余裕がある。

## `pcaptool` の追加コマンド

| コマンド | 内容 |
|---|---|
| `show FILE [-f 式] [-n 件数]` | 1 行 1 パケット。番号は**ファイル内の通し番号**(フィルタしても変わらない) |
| `detail FILE N` | N 番目を層ごとに表示 + 16 進ダンプ。異常は理由つき |
| `dns FILE [-n 件数]` | UDP 53 / 5353 の DNS を表示。読めなかった件数と、未対応の TCP DNS の件数を stderr に |

存在しないファイルなどの OS エラーは、トレースバックではなく `エラー: …`(終了コード 1)。パイプが閉じられた(`| head`)場合は静かに終わる。

## 検証

| 観点 | 方法 |
|---|---|
| 期待値 | 仕様書の図から `int.to_bytes` で 1 フィールドずつ手組みするビルダー(本体・BPF 用ビルダーと独立)と、人が書いた期待値表 |
| 2 実装の一致 | `summarize == dissect` を、コーパス・全切り詰め長・変異ファジング 24,000・ランダム 4,000 で |
| 実カーネル(lo) | TCP: SYN → SYN/ACK → ACK の seq/ack 関係、シーケンス番号の連続、FIN、300,000 バイトの `payload_len` 合計(snaplen 128)、IN/OUT の同一性、snaplen=50 で TCP ヘッダが切れた場合。UDP/DNS: ポート・`payload_off`・DNS の解析 |
| 変異テスト | 解析コードを意図的に壊す(境界値、単位、フラグ、ポインタ検査の削除 …)39 件を 1 件ずつ → **全件でテストが失敗**(生き残り 0) |
| 防御 | 悪意ある DNS(ループ、巨大な件数、長大な名前)、IPv6 拡張ヘッダの連鎖、不正な長さ、すべての切り詰め |

### 検証で分かった/直したこと

- 変異テストで「拡張ヘッダの上限(8 個)の境界」を検査するテストが無かった(10 個で 1 回試していただけ) → ちょうど 9 個のケースを追加。
- lo では 1 つのパケットが IN と OUT の 2 回見える → テストは方向で分けて数える。
- 存在しないファイルを `pcaptool` に渡すとトレースバックが出ていた → 1 行のエラーに。
- 変異テストの自己検証: 変異版と元のソースが**同じサイズ・同じ秒**だと、古い `.pyc` が使われて結果が狂う(実際に 1 回だけ発生)。
  → `PYTHONDONTWRITEBYTECODE=1` で全変異をやり直して確認した。

## 検証できていないこと(利用者の環境で)

- **IPv6 の実カーネル経由のテスト**: この開発環境のカーネルは IPv6 に非対応(`AF_INET6` ソケットが作れない)ため skip される。
  IPv6 の解析は手組みパケットと 2 実装の一致で網羅しているが、WSL2 では `pytest -rs` で skip されていないことを確認してほしい。
- **IP フラグメントの実機テスト**: lo の MTU が 65536 でカーネルが分割しないため、フラグメントは手組みパケットのみ。
- 実際のネットワーク(NIC、VLAN タグのオフロード)での確認。WSL2 の `eth0` は WSL 内の通信しか見えない。

## Step 7(Flow Analysis)への引き継ぎ

Flow は `PacketConsumer` として `AnalysisSink` にぶら下がり、`PacketSummary` だけを読む。
- フロー鍵は `(ip_version, src, dst, sport, dport, proto)` を正規化(小さい方を先に)。`has_ports` が False のパケット(ICMP、後続フラグメント)は
  ポートなしのキーで扱う。`vlan` を鍵に含めるかは設計時に決める。
- 方向は `direction`(IN/OUT)ではなく、**最初に見たパケットの向き**で決める(lo では 1 パケットが IN/OUT の 2 回見える点に注意:
  lo を監視するなら、OUT だけを使うか、重複を除く必要がある)。
- TCP 状態は `tcp_flags` / `tcp_seq` / `tcp_ack` / `payload_len` から推定する。`F_TRUNCATED` のパケットは TCP の値を持たない。
- 時刻は `ts_ns`(パケット時刻駆動。壁時計に依存しない)。
