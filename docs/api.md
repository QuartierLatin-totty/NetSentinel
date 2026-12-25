# API と WebSocket(Step 10)

`netsentinel run` が提供する、**読み取り専用**の API。画面(Step 11 の UI)や他のツールが、いまの状態と保存した履歴を読むための入口です。
標準ライブラリだけで作られていて(`http.server` + 自前の WebSocket)、新しい依存はありません。

- **既定では無効**です(`[api] enabled = false`)。攻撃面は、必要な人だけが開く。
- 有効にしても、待ち受けるのは **ループバック(127.0.0.1 / ::1)だけ**です。別の機器から見たいときは、公開せずに **SSH のポート転送**を使います(TLS を持たないため)。
- **root では動きません**。`netsentinel run` を専用ユーザーで動かす(Step 9 の systemd ユニットのとおり)。root だと起動時に拒否します。
- 操作(書き込み・設定変更・遮断)は**ありません**。`GET` だけです(Step 14 の「対応」は別プロセス・別の仕組み)。

## はじめかた

```bash
# 1. トークンを作る(256 ビットの乱数)。画面に出さず、0600 のファイルに書く
netsentinel api token --write /etc/netsentinel/api.token        # 所有者は netsentinel ユーザーにする: chown netsentinel: ...

# 2. 設定
#   [api]
#   enabled = true
#   token_file = "/etc/netsentinel/api.token"      # または環境変数 NETSENTINEL_API_TOKEN
netsentinel config check -c /etc/netsentinel/netsentinel.toml  # トークンが読めるか・設定が正しいかを確認

# 3. 起動して、呼ぶ
curl -H "Authorization: Bearer $(cat /etc/netsentinel/api.token)" http://127.0.0.1:8765/api/v1/status
```

トークンは **32 文字以上**(`netsentinel api token` は 43 文字)。弱い・無い場合は、起動時に設定の誤り(終了コード 78)で止まります。値はログにもエラーにも出しません。

## 防御(誰から何を守るか)

脅威は「**同じ PC の、ブラウザ上の別サイトのページ**」と「**同じ PC の、他のプロセス**」。ループバックだけでは、前者を防げません(ブラウザは 127.0.0.1 に要求を送れる)。

| 脅威 | 対策 |
|---|---|
| ネットワーク越しの接続 | ループバック以外の `host` は設定の時点で拒否。接続元もループバックか確認(多重防御) |
| 他のサイトのページからの呼び出し(CSRF・WebSocket の乗っ取り) | **Origin 検査**: Origin があれば、許可したもの(自分自身 `http://127.0.0.1:<port>` / `http://localhost:<port>` と `allowed_origins`)だけを通す。CORS のヘッダは出さない(別オリジンのページは応答を読めない)。WebSocket は、ブラウザが同一オリジン制約を適用しないので、**握手の時点で**断る |
| DNS リバインディング(攻撃者のドメインを 127.0.0.1 に解決させる) | **Host 検査**: 自分のアドレス以外の Host は 403。Origin 検査より先に行う |
| 他のプロセス | **トークン**(`Authorization: Bearer`)。照合は SHA-256 + `hmac.compare_digest`。**URL(クエリ)には載せない**(履歴・ログ・Referer に残るため)。ファイルは 0600 でないと読まない |
| 巨大・遅いリクエスト | 要求行 + ヘッダは合計 16 KiB まで、読み取りは合計 `request_timeout_s`(1 バイトずつ送り続ける攻撃にも効く)。GET 以外・本文つきは拒否。URL は 2,048 バイトまで、クエリは 1,024 バイトまで |
| 接続の使い切り | 同時接続 `max_connections`、WebSocket `max_ws_clients` に上限。あふれた分は 503 |
| 遅い WebSocket クライアント | 送信が `ws_send_timeout_s` 詰まったら切る。サーバには溜めない(受け取れるのは常に**最新の 1 つ**) |
| 応答にパケット由来の文字列(DNS 名など)が入る | JSON は **ASCII のみ**(制御文字・双方向制御文字は必ず `\uXXXX`)。`nosniff`・`no-store`・CSP `default-src 'none'`。**UI は、表示するときに必ずエスケープすること**(`textContent` を使う。`innerHTML` に入れない) |
| エラーから内部情報が漏れる | 例外の詳細は返さず(ログにだけ)、DB のエラー文も返さない |
| 認証失敗のログで埋められる | ログは 10 秒に 1 回に間引く。回数は `/api/v1/status` の `api.unauthorized` で見える |

検査の順序(REST): Host → Origin → 本文の拒否 → (`/healthz` と WebSocket) → トークン → ルート。**トークンが無いと、存在しないパスも 401**(どのパスがあるかを教えない)。

## REST

すべて `GET`。トークンが要ります(`/healthz` だけ不要で、`{"ok":true}` を返すだけ)。時刻の指定(`since` / `until`)は、`90s` `30m` `2h` `7d`(いまから過去へ)・UNIX 秒・ISO 8601(タイムゾーンなしは UTC)。
未知のパラメータ・重複・範囲外は **400**(黙って無視しません)。

| パス | 内容 | パラメータ |
|---|---|---|
| `/api/v1/status` | バージョン、稼働時間、モード(live / pcap)、保存の状態(down・待ち・失った数)、agent の状態、自プロセスの資源(`process`: RSS・ピーク RSS・CPU 秒・CPU 率・スレッド数・fd 数。`netsentinel soak` が使う)、スナップショットの連番と古さ、API 自身の統計 | なし |
| `/api/v1/snapshot` | いまの全体像(下記。WebSocket で流れるものと同じ) | なし |
| `/api/v1/health` | 健全性だけ(取りこぼし・問題の一覧) | なし |
| `/api/v1/flows/active` | いま続いているフローの上位 | `limit`(1〜100、既定 20)、`sort`(`bytes` / `packets` / `syn`) |
| `/api/v1/flows` | 保存したフロー(新しい順) | `since` `until` `addr`(IP)`port` `proto` `run_id` `limit`(1〜1000、既定 100)`offset`(0〜9000) |
| `/api/v1/traffic` | 保存した通信量(1 分バケット。粗くもできる) | `since`(既定 1 時間前)`until`(既定 いま)`resolution`(60 / 300 / 900 / 3600 秒) |
| `/api/v1/events` | 健全性イベント(いつ何が見えていなかったか) | `since`(既定 24 時間前)`limit`(1〜1000) |
| `/api/v1/runs` | core の起動の履歴 | `limit`(1〜100) |
| `/api/v1/alerts` | 検知のアラート(新しい順)。DB があれば履歴、無ければ起動してからのメモリ上のぶん(`source`)。検知も保存も無効なら 404 `detect_disabled` | `since`(既定 24 時間前)`limit`(1〜1000、既定 100)`detector`(`port_scan` / `syn_flood` / `dns` / `beacon` / `bad_ip` / `fanout` / `conn_fail` / `volume` / `long_conn` / `odd_packets` / `baseline` / `ja4` / `dns_domain` / `dns_server` / `bad_name`)`min_severity`(0〜3)`addr`(IP。送信元か宛先)`kind`(種類。完全一致)`text`(message / subject に含まれる文字。64 文字まで。英字の大文字小文字は区別しない) |
| `/api/v1/tls` | TLS クライアントの記録(Step 20。内部ホストごとの JA4・SNI・宛先・初めて/最後・回数。最後に見た順)と、`ja4s`(返した行を JA4 でまとめた、使ったホストの数・SNI の種類・接続数)。DB があれば `source: "db"`(反映は約 1 分遅れる)、無ければメモリ(`"memory"`)、検知も保存も無効なら 404 `detect_disabled`。JA4 は実装の目印で、悪性の判定ではない | `limit`(1〜2000、既定 200)`host`(IP)`ja4`(JA4 の形)`sni`(ASCII。小文字にして一致) |
| `/api/v1/incidents` | 同じホストの検知を時間でまとめたもの(Step 22。新しい順)。`stages` は最初に現れた順の段階。誤検知の規則に当てはまる保存済みアラートは除く(`hidden_by_suppression`)。読み取りだけ | `since`(既定 24 時間前)`limit`(1〜200、既定 50)`addr`(ホスト)`min_severity`(0〜3)`alerts`(`1` で各 incident のアラートも) |
| `/api/v1/hosts` | ホストを「調べる順」に並べたもの(Step 22)。`score` は確率ではなく順番の目安で、`breakdown`(検知器ごとの件数・上限前後の点数)が付く。`scoring` に半減期・上限 | `since` `limit`(1〜200、既定 50) |
| `/api/v1/host` | 1 台の詳細(Step 22): 危険度の内訳・incident(アラートつき)・1 時間ごとの変化(`activity`: アラート数・外部への送信量・接続した相手の数)・新しく見えた相手(`new_seen`)・TLS | `addr`(必須)`since`(既定 24 時間前。最長 7 日) |
| `/api/v1/new` | 新しく見えたホスト・接続先・ポート・名前など(「初めて」の記録。Step 22。初めて見えた時刻の新しい順)。保存が無効なら 404 `storage_disabled` | `since`(既定 24 時間前)`limit`(1〜500、既定 100)`host`(IP)`kind`(`host` `peer` `port` `name` `ja4` `tls` `dnssrv` `dns`) |
| `/api/v1/suppressions` | 誤検知として記録された規則(Step 22。読み取りだけ。作る・終わらせるのは CLI の `netsentinel suppress`)。保存が無効なら 404 | `all`(`1` で終わったものも)`limit`(1〜1000) |
| `/api/v1/storage` | 保存件数とスキーマのバージョン(30 秒キャッシュ) | なし |

### 対応(Step 14。読み取り専用)

| パス | 内容 | パラメータ |
|---|---|---|
| `/api/v1/response/actions` | 対応の提案・適用の記録(新しい順)。`[response] mode = "off"` のとき 404 `response_disabled` | `since`(既定 24 時間前)`limit`(1〜1000)`status`(`pending` `approved` `applied` `removing` `rejected` `expired` `removed` `failed` `dry_run`)`addr`(IP) |
| `/api/v1/response/audit` | 監査記録(いつ・何が・誰が) | `since` `limit` `action_id` |

**承認・却下・遮断・解除は、API にも画面にも無い**(CLI の `netsentinel response ...` だけ。`docs/response.md`)。トークンが漏れても、遮断は増えない。

### ページング(`/api/v1/flows`)

`limit` と `offset` で読みます。`has_more` が true なら、まだあります。**`offset + limit` は 9,999 まで**(最新の約 1 万件の窓。それより古いものは `since` / `until` で絞る)。
「前のページの最後の時刻より前」で切る方式にしていないのは、**同じ時刻(ナノ秒)のフローが複数あっても、取りこぼし・重複がない**ようにするためです(テストで確認)。

### 履歴が無いとき

`[storage] backend = none` では、履歴の API(`flows` / `traffic` / `events` / `runs` / `storage`)は **404 `storage_disabled`**(`alerts` だけは、検知が有効ならメモリ上の直近のぶんを返す。詳しくは `docs/detect.md`)。live の API(`status` / `snapshot` / `health` / `flows/active`)だけ使えます。
DB に接続できないときは **503 `storage_unavailable`**(live は影響を受けません)。

### 負荷の守り

- `snapshot` / `health` は、Service が 1 秒ごと(`tick_interval_s`)に作る状態を**使い回す**だけです。クライアントが何人いても、解析スレッドの lock を使う `view()` は tick ごとに 1 回です(テストで、クライアント 6 + 連打 3 のときも回数が変わらないことを確認)。
- `flows/active` は全フローを走査するので、同じ条件の結果を **1 秒使い回します**(連打されても、走査は 1 秒に 1 回)。

### エラーの形

```json
{"error": {"code": "bad_request", "message": "limit: 1〜1000 の整数で指定してください"}}
```

`code`: `bad_request` / `unauthorized` / `bad_host` / `bad_origin` / `not_found` / `method_not_allowed` / `uri_too_long` / `header_too_large` / `storage_disabled` / `storage_unavailable` / `no_snapshot` / `internal_error` ほか。

## スナップショット

`/api/v1/snapshot` と WebSocket の `snapshot` メッセージは同じ形です(`netsentinel live --json` と同じ内容に、`service` を足したもの)。

```json
{"type":"snapshot","seq":123,"data":{
  "time":"2026-11-29T07:00:00Z","source":"eth0","elapsed_s":3600.1,"finished":false,
  "rate":{"pps":812.4,"bps":5231040.0,"window_s":5},
  "stats":{"totals":{...},"seconds":[...],"minutes":[...],"top_sources":[...],"top_destinations":[...],"dns":{...}},
  "health":{"level":"OK","issues":[],"recent_drops":0,"total_drops":0,...},
  "flows":{"active":412,"created":9120,"exported":8708,"evicted":0,"top":[{...フロー...}]},
  "pipeline":{"frames_in":..., "frames_dropped":0, "queue_depth":0, "queue_bytes":0, "queue_bytes_peak":0},
  "analysis":{"packets":...,"internal_errors":0},
  "service":{"mode":"live","agent":"agent に接続中","storage":{"backend":"sqlite","enabled":true,"down":false,"queued":0,"lost":0,"written_flows":8708,"run_id":7},"process":{"rss_bytes":58720256,"peak_rss_bytes":61865984,"cpu_seconds":412.3,"cpu_percent":8.4,"threads":14,"open_fds":41}}
}}
```

起動の直後から(最初の tick を待たずに)取れます。`seq` は 1 つずつ増えるので、クライアントは「取りこぼした・古い」を判断できます。

## WebSocket

`ws://127.0.0.1:8765/api/v1/ws`。サーバが約 1 秒ごとに最新のスナップショットを送ります(`tick_interval_s` に従う)。

**認証は 2 通り**(どちらかで十分):

1. 握手の `Authorization: Bearer <token>`(ブラウザ以外のクライアント)。付けたのに違えば、接続させず 401。
2. **最初のメッセージ**(ブラウザ。ブラウザの WebSocket は、ヘッダを付けられない): 接続後 `ws_auth_timeout_s`(5 秒)以内に `{"type":"auth","token":"..."}`。URL にトークンを載せる方式は、わざと提供していません。

| 方向 | メッセージ | 意味 |
|---|---|---|
| ← | `{"type":"hello","version":1,"auth_required":true}` | 接続直後 |
| → | `{"type":"auth","token":"…"}` | 認証。成功で `{"type":"auth_ok"}`、失敗で `{"type":"error","code":"unauthorized"}` のあと close **4401** |
| ← | `{"type":"snapshot","seq":n,"data":{…}}` | 認証後、新しいスナップショットのたびに。接続した直後にも、最新のものが 1 つ届く |
| → | `{"type":"ping"}` | 生存確認。`{"type":"pong"}` が返る(WebSocket の ping / pong も使える) |

close の番号: **1000** 正常 / **1001** サーバの停止・応答なし / **1002** プロトコル違反 / **1003** binary は不可 / **1007** UTF-8 でない / **1008** 不明なメッセージ・多すぎる(1 秒に 20 通まで)/ **1009** 大きすぎる(クライアント → サーバは 4,096 バイトまで)/ **4401** 認証できない・時間切れ。

クライアントは、`ws_idle_timeout_s / 3` ごとに ping が届き、`ws_idle_timeout_s`(60 秒)何も返さなければ切られます(ブラウザは自動で pong を返します)。

```js
// ブラウザの例(トークンは、利用者に貼り付けてもらい、sessionStorage に置く。ページに埋め込まない)
const ws = new WebSocket("ws://127.0.0.1:8765/api/v1/ws");
ws.onopen = () => ws.send(JSON.stringify({type: "auth", token}));
ws.onmessage = (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.type === "snapshot") render(msg.data);   // render は、文字列を textContent で入れる
};
```

```python
# Python(標準ライブラリだけで REST)
import json, urllib.request
req = urllib.request.Request("http://127.0.0.1:8765/api/v1/snapshot", headers={"Authorization": f"Bearer {token}"})
print(json.load(urllib.request.urlopen(req))["data"]["rate"])
```

## 設定(`[api]`)

| キー | 既定 | 意味 |
|---|---|---|
| `enabled` | `false` | API を有効にする |
| `ui` | `true` | ダッシュボード(ブラウザ用の画面。`docs/ui.md`)も配る。API だけなら `false` |
| `host` / `port` | `127.0.0.1` / `8765` | ループバックの IP アドレスだけ(`localhost` のような名前は、解決結果が曖昧なので不可)。`port = 0` は試験用 |
| `token_env` / `token_file` | `NETSENTINEL_API_TOKEN` / 空 | トークンの置き場所(ファイルは 0600 以下) |
| `allowed_origins` | `[]` | 既定の Origin に加えて許すもの(`https://dash.example` の形。`*` は不可) |
| `max_connections` / `max_ws_clients` | 32 / 8 | 同時接続の上限 |
| `request_timeout_s` | 10 | 要求の読み取りの上限(合計) |
| `ws_send_timeout_s` | 5 | 送信が詰まった WebSocket クライアントを切る |
| `ws_auth_timeout_s` | 5 | 接続から認証までの猶予 |
| `ws_idle_timeout_s` | 60 | 何も返さないクライアントを切る |

## 起動・停止

- 起動の検査(**DB に run を作る前**): root でないこと、トークンが読めて十分に長いこと。違えば終了コード **78**(systemd が再起動を繰り返さない)。
- ポートが使用中などで待ち受けられないときは、取り込みを始める前に終了コード **1**(再起動で直るかもしれない)。
- 停止では、**最初に** API を止めます(WebSocket のクライアントには 1001 で知らせる)。そのあと、残りのフロー・通信量の保存へ進みます。
- 保存先(DB)が止まっても、API は動き続けます(`storage.down` が true になるだけ)。

## 検証

- **プロトコル**: WebSocket のフレームは、サーバ側の実装を使わずに書いた**独立したクライアント**(テスト側)で検算。RFC 6455 の例、最短でない長さ・予約ビット・未知の opcode・断片化・UTF-8・サイズ上限(ヘッダが読めた時点で拒否)、**バイトの届き方に依らない**こと、ランダムなバイト列・変異させた列を与えても、プロトコル違反以外の例外を出さず、バッファが増えないこと(ファジング)。
- **防御**: Host / Origin / トークン(各種の不正な値)・順序・DNS リバインディングの再現・CORS ヘッダが無いこと・巨大ヘッダ・1 バイトずつ送る遅い攻撃・接続数の上限・GET 以外と本文・奇妙なリクエスト対象・ゴミを送ってもサーバが生きていること・トークンがログとエラーに出ないこと・制御文字が応答に生で出ないこと。
- **WebSocket**: 握手の検証、認証の 3 経路と失敗(4401)、認証前はデータが来ないこと、最新だけが届くこと、**読まないクライアントが切られ、他のクライアントと REST に影響しないこと**、突然切れたクライアントの後始末、ping に答えない/答えるクライアント、プロトコル違反ごとの close 番号、洪水、上限、停止時に全員へ 1001。
- **履歴**: メモリと SQLite の両方で、ページングが「全部・重複なし」(同時刻のフローがあっても)、フィルタが独立した計算(直接のフィルタ)と一致、通信量の粗い集計の合計が 1 分の合計と一致(保存則)。
- **全体**: pcap の再生中と、実際の agent(IPC)を使った live で、`live --json` と同じ形のスナップショットが取れて、WebSocket の数が画面の数と一致すること。DB が止まっても API が動くこと。停止で 1001。クライアントが増えても `view()` の回数が変わらないこと。root での起動拒否・トークンなし・ポート使用中。
- **変異テスト**: 防御の条件・境界・順序を 108 通り壊して(Host / Origin / トークン / 長さ・時間の上限 / 認証の期限 / フレームの境界 / ページングの境界 / キャッシュ / 停止の順序 など)、テストが落ちるかを確認。
  最初は 22 通りが生き残り、うち **14 通りは本当にテストの穴**だった(例: 断片化の途中に来た未知の opcode を「続き」として取り込んでしまう、`Connection` ヘッダに `upgrade` が無くても握手できる、
  非 ASCII の数字 `٥` を数として受け付ける、握手の直後に続けて送られたフレームを読み過ぎて失う、`until` の端数の切り上げ、など)。**どれもテストを足して検出できるようにした**(再実行で生存 0)。
  残りの 8 通りは結果が変わらない変異(標準ライブラリが先に同じ拒否をする / 冗長な二重の検査 / `O_EXCL` が先に失敗する / 例外の経路が別でも同じ close 番号になる、など)。
