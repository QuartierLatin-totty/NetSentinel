# TLS の ClientHello の抽出(Step 19)と JA4(Step 20)

TCP の先頭の **ClientHello** から、「どこへ(SNI)・何で(ALPN・TLS の版・暗号スイート・拡張の並び)つなごうとしているか」を取り出します。
暗号化されたあと(ServerHello 以降・証明書・アプリのデータ)は**読みません**。ここで取り出した値から、Step 20 で **JA4**(クライアントの指紋)を作り、「いつもと違う TLS クライアント」を
根拠つきで知らせます(下の「JA4」)。**JA4 だけでは悪性と言わず、自動遮断にもつながりません**(Step 19 の取り出しそのものは、単独ではアラートを出しません)。

```
 AnalysisSink ─ on_packets ─▶ DetectionEngine ─▶ TlsEventSource ──▶ TlsEvent(読めた / 読めなかった理由つき)
                                                   │  ├ 1 パケットで完結 … 状態なし。パケットだけで読む
                                                   │  └ 分割されている … FirstFlightAssembler(上限つき)で先頭だけ並べ直す
                                                   ├─▶ 検知器の on_tls(wants_tls = True のもの。`ja4` / `dns_server`(DoT・DoH)/ `bad_name`(SNI)/ `beacon`(SNI ごとの組)検知器)─▶ HostHistory.on_tls(JA4・SNI・宛先の記録)
                                                   └─▶ 件数・欠け(DetectStats.tls)─▶ 画面の「TLS」タイル / API / 健全性
 pcaptool tls … 同じ TlsEventSource を pcap に使う(画面と同じ結果)
```

| 部品 | 場所 | 役目 |
|---|---|---|
| `parse_client_hello` | `analysis/tls.py` | バイト列 → `ClientHello`。純粋な関数(状態・時計・ネットワークなし。Rust に置き換えやすい) |
| `FirstFlightAssembler` | `analysis/tls_stream.py` | 分割された ClientHello だけを、上限つきで先頭から並べ直す(汎用の TCP 再構成ではない) |
| `TlsEventSource` | `analysis/tls_events.py` | パケットの束 → `TlsEvent`。1 束 1 回だけ読む(DnsEventSource と同じ形) |
| `TlsEvent` / `TlsCounters` | `core/models/tls_event.py` | イベントの形と、累計の数 |

## 入力

- TCP のパケットで、L4 ペイロードの先頭が「`16 03 0x xx xx 01`」(ハンドシェイクのレコード・版 3.0〜3.4・長さ・ClientHello)のもの。
  **ポートでは絞りません**(TLS は 443 以外でも使われる)。TCP ペイロードの先頭 6 バイトを見るだけなので、ClientHello 以外の TCP パケットの
  追加の費用は 0.1〜0.25 µs です(測定は「費用」の節)。
- ループバック IF の IN 側の複製は飛ばします(同じパケットを 2 回読まないため。DNS と同じ)。
- 先頭でない IP 断片は読みません。IP 断片の先頭は、読み切れないので「切れた」(`truncated`)と数えます。

## 出力(TlsEvent)

`ts_ns`(ClientHello の最初のパケットの時刻)、`src`/`dst`/`sport`/`dport`(クライアント → サーバー)、`status`、`hello`、`segments`(何個の TCP セグメントから読んだか)。

`hello`(`ClientHello`)の項目: レコード版・`legacy_version`・session_id の長さ・**暗号スイート(届いた順。GREASE を含む)**・
**拡張の番号(届いた順。GREASE を含む)**・SNI(最初の host_name)・ALPN(最大 16)・supported_versions・supported_groups・signature_algorithms(届いた順)・
ECH(0xfe0d)の有無・読んだ長さ・`issues`(拡張の中の不備)。GREASE の除外・並べ替え・ハッシュは Step 20(JA4)の仕事で、ここでは**生の値のまま**持ちます。
ECH があるとき、SNI は外側の名前で、本当の行き先ではありません(`ech = true` で区別できます)。

`status`(読めなかったときも、理由つきのイベントにします。「見えていない」を数えるため):

| status | 意味 | 主な原因 |
|---|---|---|
| `ok` | 読めた | |
| `undecodable` | ClientHello のように始まっているが、長さが合わないなどで読めない | 壊れている・偽物 |
| `truncated` | キャプチャ(snaplen)か IP 断片で切れていて、読み切れない | snaplen が小さい(2048 にすると読める) |
| `too_large` | 宣言された長さが 8 KiB を超える | メモリを使わせる偽物 |
| `incomplete` | 分割の続きが 5 秒以内に来なかった | 取りこぼし・先頭だけの大量送信 |
| `dropped` | 並べ直しの上限(下)のために、読むのをやめた | 大量の偽の先頭・順序外の細工 |

## 上限と破棄の方針(T19-1 で決めた値)

**攻撃者は、ClientHello の先頭だけを大量に送って、並べ直しの表を溢れさせられます。** そのため、覚える量は固定の上限で縛り、
超えたものは**覚えずに捨てて、数えます**(古いものを追い出して新しいものを受ける方式は、偽の先頭の洪水に正当な接続を押し出されるので採りません)。

| 上限 | 値 | 超えたとき |
|---|---|---|
| ClientHello 全体(レコードのヘッダ込み) | **8 KiB** | 宣言の時点で `too_large`。読まない・覚えない |
| 1 接続で覚えるバイト(続きの待ち分を含む) | **8 KiB** | 超える分は切り捨てる |
| 同時に待つ接続 | **512** | 新しい先頭は始めずに `dropped`(`dropped_full`) |
| 覚えるバイトの合計 | **4 MiB**(= 512 × 8 KiB) | 同上 |
| 待つ時間 | **5 秒**(先頭のパケットの時刻から) | `incomplete`。表から消す |
| 間が空いたセグメント(順序外) | 1 接続あたり **4 個** | `dropped`(`dropped_ooo`)で、その接続を諦める |
| 1 つのハンドシェイクがまたぐレコード | 8 | `undecodable` |
| SNI の長さ / ALPN の数 | 255 バイト / 16 個 | 先頭だけ残し、`issues` に記録 |

- **1 パケットで完結する ClientHello は、状態を持ちません**(大多数。ポスト量子の鍵共有を入れたブラウザでも約 1.7 KiB で、MTU 1500 のとき 2 パケットになることがあります)。
- 重なったバイトは**先に届いた方を正**とします(あとから別の内容で上書きさせない)。再送は `duplicates` に数えます。
- 先頭より前のバイトは読みません(先頭が見えていない接続は始められない)。シーケンス番号の折り返しは扱います。
- 同じ 4 つ組で、8 KiB の範囲の外に新しい先頭が来たら、前のものは `incomplete`、新しい接続として始め直します。
- 時間はパケットの時刻だけを使います(pcap の再生でも同じ結果)。期限は、続きのパケットが来たときと、束の終わりに調べます。
- 解析は、受け取った長さで上限が決まります(8 KiB を超えて読まない)。**長さは全部検査**し、読めなければ `TlsError`(足りないだけなら `TlsIncomplete`、大きすぎれば `TlsTooLarge`)で、
  呼び出し側が理由つきのイベントにします。`parse_client_hello` は、これら以外の例外を出しません(ファズで 0 件)。
- 文字列(SNI・ALPN)は、印字できる ASCII(空白と `\` を除く)だけをそのまま、他は `\DDD` にします(画面・DB・ログに出しても安全)。

## 健全性・画面・API

- `DetectStats.tls`(API の `alerts.tls`): `candidates`(読もうとした数)・`ok`・`reassembled`(うち分割を並べ直したもの)・`undecodable`・`truncated`・`too_large`・`incomplete`・
  `dropped_full`・`dropped_ooo`・`duplicates`・`pending` / `pending_bytes`(いま覚えている量)。
- 健全性: 直近の窓で `truncated` が増えたら **`tls_truncated`**(WARN。snaplen を 2048 に)、`incomplete`・`too_large`・`dropped_*` が増えたら **`tls_missed`**(WARN。取りこぼし、または大量の偽の接続の可能性)。
  `undecodable`(壊れた・偽物)は、通信が壊れていることを示すだけなので、健全性には出さず数だけ持ちます。
- 画面(live)の「TLS(ClientHello)」タイル: 読めた数、分割から読んだ数、読めなかった数(うち snaplen で切れた数)、待っている数。
- `pcaptool tls capture.pcap`: ClientHello を 1 行ずつ表示します(時刻・アドレス・TLS の版・sni・alpn・暗号スイート数・拡張数・ech・セグメント数)。読めなかったものも理由つきで表示し、終了時に
  続きが来なかったものも `incomplete` として出します。`--ok-only`・`-n` あり。
- 設定: `[detect.tls] enabled`(既定 true)と、Step 20 で足した記録の上限 `max_entries` / `max_per_host`(下の「JA4」)。ClientHello を読む側の上限(8 KiB・512 接続・4 MiB・5 秒)は、安全のために固定です(設定で緩められません)。

## 確かめたこと

- **実際の openssl**: lo で `openssl s_client`(`-servername`・`-alpn`・`-tls1_2` / `-tls1_3`・SNI なし・UTF-8 の名前)を 6 通り流して録画したもの
  (`tests/unit/data/lo_openssl.pcap`)を読み、コマンドで指定した SNI・ALPN・版が一致することを試験にしています(OpenSSL 3.0.13)。
  別に、その場で `openssl s_client` を起動して受け取ったバイト列を読む試験もあります(`openssl` が無い環境では飛ばします)。
- **仕様からの手組み**: RFC 8446 / 5246 の形を `struct` で別実装し(`tests/unit/tls_builders.py`)、各項目・拡張の不備・長さの不一致 16 通り・レコードをまたぐハンドシェイクを検査。
- **ファズ**: 乱数 4,000 件・実物の ClientHello の変異と切り詰め 12,000 件・全位置の切り詰めと 1 バイト変更で、`TlsError` 以外の例外は 0 件。
  パケット単位の乱数(欠け・snaplen・順序入れ替え 3,000 件)でも例外 0・上限内。
- **再構成**: 2 分割・3 分割・順序外・重複・重なり(先着優先)・折り返し・期限切れ・別接続の混在・snaplen で切れた続き・偽の先頭 5,000 件(512 件で止まり、4 MiB 以内、期限後は 0 に戻る)・
  乱数攻撃 3 万回でも覚える量が上限以内。

## 費用(`netsentinel bench`、この環境での測定)

- `parse_client_hello`(ブラウザ相当の約 330 バイト): 約 **6 µs**。ClientHello 1 件あたり(パケットの選別・分割の並べ直しを含む)約 **16 µs**。
- ClientHello 以外の TCP パケットの追加費用は、**0.13〜0.25 µs / パケット**(先頭 6 バイトを見るだけ)。
- `tls` シナリオ(11〜12 パケットごとに ClientHello が 1 つ。実際の通信よりかなり密。2 回測定): TLS 抽出あり 75〜83k pps、`--no-tls` 101〜125k pps。RSS の増加は同じ(49 MB)。
  30k pps の目標に対して、この密度でも余裕があります。`mixed`(TLS を含まない)は差が測定のばらつきの範囲(45〜52k pps、どちらも)です。
- `tls_flood`(偽の先頭が送信元を偽装して来続ける。30 万フレーム): RSS の増加は TLS 抽出あり 189 MB / なし 188 MB(フロー表の上限で決まる分で、TLS 抽出の分は増えない)。

## 限界(正直に)

- **QUIC(HTTP/3)の ClientHello は読みません**(UDP。Initial パケットは別の暗号化が要る。別の Step で扱うかを決めます)。
- ClientHello の**先頭のパケットが見えていない**接続(キャプチャを途中から始めた・取りこぼした)は、読めません。続きのセグメントだけが先に届く順序入れ替えも、読めません(先頭の方が先に来る通常の入れ替えは読めます)。
- 再送された ClientHello(完了後の再送)は、2 件のイベントになりえます(重複の排除はしません)。
- ECH を使う接続の SNI は、外側の名前です。ClientHello の中の本当の行き先は見えません(見えないこと自体を `ech` で区別します)。
- TLS 以外(STARTTLS の平文の段階・SSLv2 形式の ClientHello)は読みません。ハンドシェイクが 8 レコードを超えて分かれているものは `undecodable` です。
- TCP のペイロードが IP 断片になっている ClientHello は、読めません(`truncated`)。
- WSL2 では、Windows 側のブラウザの通信は Linux のインターフェイスに見えないので、読めるのは Linux 側の通信だけです。
- 実際の大規模なネットワークでの `incomplete` の出方(取りこぼしの多い環境で、警告がうるさくならないか)は、まだ実運用で確かめていません。

## JA4(Step 20)

**採用するのは JA4(TLS クライアントの指紋)だけ**です。JA4+ の他の指紋(JA4S・JA4H・JA4X・JA4T など)は使いません(ライセンスが別で、必要になっていません)。
JA4 自体の仕様は BSD-3-Clause です。計算は `analysis/ja4.py` の純粋な関数 `ja4(hello, proto="t")`(状態・時計・ネットワークなし。Rust に置き換えやすい)。

```
JA4 = a _ b _ c        例: t13d1516h2_8daaf6152771_e5627efa2ab1
a  = 種別(t = TCP / q = QUIC / d = DTLS)+ 版(13 / 12 / 11 / 10 / s3 / s2 / d1 / d2 / d3 / 00)
     + SNI の有無(d = あり / i = なし)+ 暗号スイートの数(2 桁、99 まで)+ 拡張の数(2 桁、99 まで。SNI・ALPN を含む)+ 最初の ALPN の先頭と末尾の文字(無ければ 00)
b  = 暗号スイート(GREASE を除く)を 4 桁の 16 進にして並べ替え、カンマでつないだものの SHA-256 の先頭 12 桁
c  = 拡張(GREASE・SNI・ALPN を除く)を 4 桁の 16 進にして並べ替え、「_」と署名方式(届いた順)をつないだものの SHA-256 の先頭 12 桁
```

- 版は、supported_versions の最大(GREASE を除く)。無ければ legacy_version。GREASE は、暗号スイート・拡張・版・署名方式のどこにあっても無視します。
- ALPN の先頭・末尾の文字が英数字でなければ、ALPN の生のバイトを 16 進にした文字列の最初と最後の文字を使います(仕様どおり)。
- 暗号スイート・拡張の並びを変える(Chrome のランダム化)ホストでも、並べ替えるので JA4 は同じになります。
- ClientHello が完結した時点で 1 回だけ作り(`TlsEvent.ja4`)、検知・記録・画面が共有します。

### 確かめたこと(T20-2)

- **FoxIO の仕様書の例**(`t13d1516h2_8daaf6152771_e5627efa2ab1`、署名方式なしの拡張のハッシュ `6d807ffa2a79`)を再現。
- **別実装との突き合わせ**: 生のバイト列から JA4 を作る独立の実装(`tests/unit/test_ja4.py` の `ja4_from_raw`)と、パーサ経由の結果が一致(乱数・GREASE・ALPN・版・個数の上限・空のリスト)。
- **実際の通信**: `openssl s_client` の録画(`tests/unit/data/lo_openssl.pcap`)から作った JA4 を固定値で検査。
- **FoxIO の公開テストデータ**(リポジトリは同梱していません。ライセンスが明記されていないため): Zeek の基準値 `sigalg-grease.pcapng` → `t13d1517h2_8daaf6152771_cb7bf5808d99`(**分割された ClientHello を並べ直して**得た値)と一致。Chrome の実通信 50 件超は `t13d1516h2_8daaf6152771_e5627efa2ab1`。
  ASCII でない ALPN(`tls-non-ascii-alpn.pcapng`)は、仕様の 16 進の規則どおり(`t13d1516bd_…`)。手元で再現するには、`git clone https://github.com/FoxIO-LLC/ja4` の場所を環境変数 `NETSENTINEL_FOXIO_DIR` に渡して `tests/unit/test_ja4.py` を実行(無ければ飛ばす)。
- **未実施**: FoxIO 公式の Wireshark プラグインとの突き合わせ(この環境に tshark が無い)。利用者の環境で `pcaptool tls` の `ja4=` と、同じ pcap の Wireshark の `ja4.ja4` を見比べてください。

### 記録(`tls_seen`、DB v6)と上限

内部ホスト → 外部の、読めた ClientHello だけを、**(ホスト, JA4, SNI(小文字)・宛先)ごとに 1 行**(初めて・最後に見た時刻と回数)で覚えます(接続ごとの行ではありません)。

| 項目 | 値 |
|---|---|
| メモリ | `[detect.tls] max_entries`(既定 20,000 件)・`max_per_host`(既定 128 件)。超えたら、そのホストの古い記録、全体なら更新の古いホストの古い記録から忘れる(値は整数に詰める) |
| JA4 → ホストの数 | JA4 の種類は 4,096、1 つの JA4 につき 64 ホストまで。上限で数えられないときは「分かりません」を返し、珍しいとは言わない |
| 保存 | 新しい行と、保存から 1 時間以上進んだ行だけを、書き込み層へ(60 秒ごと)。DB には別スレッドが書く |
| 保存期間 | `[storage] store_history = false` で保存しない(メモリだけ)。`[storage.retention] history_days`(既定 90 日)を過ぎた行は消える(「初めて」の記録と同じ) |

SNI は、どのサイトに行ったかの記録になります。**保存したくなければ `store_history = false`**、短くしたければ `history_days` を。
JA4 の学習の起点は、ホストごとの「TLS を初めて見た時刻」(`seen_entries` の kind `tls`)です。v5 から更新した直後(TLS の記録が無い)でも、全ての JA4 が「初めて」にならないように、
そのホストの TLS を見始めてから `learning_hours`(既定 48 時間)は、初めての JA4 を知らせません。

### 検知(`ja4` 検知器、`[detect.ja4]`)

**JA4 だけでは「悪性」と言いません**(JA4 はクライアントの実装の目印で、正規のアプリも更新・追加で変わります)。出すのは、確信度の低い「いつもと違う」の知らせと、根拠(JA4・SNI・ALPN・宛先・ほかのホストが使っているか)だけです。**自動の対応(遮断)の規則は無く**、`response` は `ja4` のアラートを提案にしません(試験で確認)。

| 種類 | 条件(既定) | 重大度 / 確信度 |
|---|---|---|
| `ja4_new` | 学習を終えたホストが、初めての JA4 を使った(記録が上限・学習中のときは出さない)。1 ホストにつき 1 時間に 5 件まで | LOW / ほかのホストが使っていれば LOW、このネットワークで初めて見る JA4 なら MEDIUM(初めての相手なら、共通の仕組みでさらに 1 段) |
| `ja4_diverse` | 1 ホストが 1 時間(固定の窓)に 8 種類以上の JA4 を使った。NAT・プロキシの背後に多数の端末があると出る | LOW / LOW |
| `ja4_known` | 自分で用意した JA4 の一覧(`watch_files`。1 行 1 件、`#` はコメント)にある JA4。**ネットワークから取得しない**。ファイルは通常のファイル・シンボリックリンク不可・誰でも書き換えられる権限は不可 | MEDIUM / MEDIUM |
| `legacy_tls` | 提示した最高の版が TLS 1.1 以下(SSL 3.0 / TLS 1.0 / 1.1 のみ) | LOW / MEDIUM |

### 画面・API・CLI

- 画面「TLS」タブ: JA4 ごとのまとめ(使ったホストの数・SNI の種類・接続数)と、ホストごとの一覧。JA4 を押すと、その JA4 だけに絞れます。読み取り専用で、パケット由来の文字列は textContent だけで描きます。
- `GET /api/v1/tls?host&ja4&sni&limit`(`docs/api.md`)。
- `pcaptool tls` の各行に `ja4=...`。

### JA4 の費用(この環境での測定)

`docs/performance.md` 3.10。

### JA4 の限界(正直に)

- JA4 は**実装の目印**で、人の意図ではありません。同じブラウザは同じ JA4 になる一方、正規のライブラリを使う攻撃者は同じ JA4 になります(**JA4 が同じだから無害、とも言えません**)。
- ブラウザのバージョンアップ・新しいアプリで、正規の「初めての JA4」が出ます。`ja4_new` は LOW にしてあり、単独で行動を決める根拠にしないでください。
- **QUIC(`q`)は作りません**(UDP の Initial の復号が要る。Step 24)。Zeek の基準値 `q13d0310h3_55b375c5d22e_cd85d2d88918`(FoxIO の `tests.ja4-tls`)を、そのときの突き合わせに使う予定です。
- ECH を使う接続の SNI は外側の名前です。ClientHello を最初のパケットから読めなかった接続は、JA4 が作れません(数は `DetectStats.tls` に出ます)。
- 実際のネットワークでの `ja4_new` / `ja4_diverse` の出る頻度(しきい値の妥当性)は、**まだ実運用で確かめていません**。
