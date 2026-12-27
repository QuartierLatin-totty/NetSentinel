# 対応(Step 14): nftables による期限つきの遮断

検知(Step 8)が出したアラートに対して、**この機器の nftables だけ**を操作して、相手との通信を一時的に止める。
「専守防衛」の約束(自分の機器だけ・外へ攻撃しない・人が最終責任を持つ)を、設計で守る。

> **既定は無効(`mode = "off"`)。** 有効にするときは、必ず `dry_run` → `approve` → (必要なら)`auto` の順に進める。
> 緊急停止はいつでも `netsentinel response flush`(または `sudo nft delete table inet netsentinel`)。

## 1. 4 つのモード

| `[response] mode` | 何をするか | 必要なもの |
|---|---|---|
| `off`(既定) | 何もしない。responder にも接続しない | — |
| `dry_run` | ルールで「こう遮断する」という**提案を記録するだけ**(状態 `dry_run`)。nftables は触らない | 保存先(メモリでも可) |
| `approve` | 提案は `pending` で待つ。**人が CLI で承認したものだけ**を適用する | 永続の保存先(SQLite / PostgreSQL)+ responder |
| `auto` | ルールに合うものを、承認なしで適用する(上限・保護・TTL は同じ) | 同上 |

* `approve` / `auto` は、保存先が永続でないと**設定の読み込みで拒否される**(再起動すると、何を遮断したか分からなくなるため)。
* **pcap の再生(replay)は、設定が何であっても `dry_run` に固定**される。responder にも本物の DB にも触れない(過去の通信で、今の機器を遮断しない)。
* 承認は **CLI だけ**。API と画面は読み取り専用(トークンが漏れても、遮断は増えない)。

## 2. 全体の構成(権限の分離)

```
 検知 ──Alert──▶ core(特権なし)                        responder(CAP_NET_ADMIN だけ)
                 ├ ルール(decide)→ 提案                ├ 自前で、もう一度すべて検査(safety / TTL / 上限 / 頻度)
                 ├ 状態機械(DB に記録・監査)             ├ nft を、絶対パス・引数配列・シェル無しで実行
                 └ ResponderClient ──AF_UNIX SEQPACKET──▶ └ nftables: table inet netsentinel
```

* core は **何の権限も持たない**(Step 9 のまま)。nftables を触れるのは responder だけ。
* responder は core を**信用しない**。アドレスの検査・TTL の上限・同時数の上限・頻度の上限を、responder 自身が(core の設定とは別に)強制する。
  core が乗っ取られても、**responder の上限を超える遮断はできない**。
* ソケット: `/run/netsentinel-responder/responder.sock`(0660)。接続時に `SO_PEERCRED` で uid を確認(`--allow-user` / `--allow-uid` で指定した相手だけ)。
  同時接続は 4 本、1 メッセージは 64 KiB まで、JSON の未知のキーは拒否。
* **期限(TTL)はカーネルが数える**: 遮断は nftables の set の `timeout` で入れる。core も responder も落ちても、期限が来れば遮断は自動で消える。
  テーブル自体は、responder が止まっても**残る**(既定。`--remove-table-on-exit` で消せる)。

### nftables の中身

```
table inet netsentinel {
  set block_in4  { type ipv4_addr; flags timeout; }   # 受信を止める相手(IPv4)。block_in6 / block_out4 / block_out6 も同様
  chain input  { type filter hook input  priority -10; policy accept;  ip saddr @block_in4 counter drop; ip6 saddr @block_in6 counter drop; }
  chain output { type filter hook output priority -10; policy accept;  ip daddr @block_out4 counter drop; ip6 daddr @block_out6 counter drop; }
}
```

* チェーンの方針は **accept**(自分の表は、遮断リストにあるものだけを落とす。他の通信には何もしない)。
* **この機器宛て(input)と、この機器から出る(output)だけ**。forward は触らない(ルーターとしては働かない)。
* 追加は「同じ要素を消してから、新しい `timeout` で入れる」(上書き。期限の延長 = 置き換え)。

## 3. 何を遮断するか(ルール)と、何を絶対に遮断しないか

### ルール(`response/decide.py`)

| 検知 | 提案 | 条件 |
|---|---|---|
| `port_scan` | **送信元からの受信**を止める(ingress) | この機器が狙われているときだけ(宛先が自分、または方向が inbound) |
| `bad_ip` | 悪性 IP との通信を止める | `details["listed"]`(一覧にあったアドレス)が src か dst と一致し、もう一方がこの機器のとき。この機器から相手 = 送信(egress)、相手から = 受信(ingress)、両方向の接触 = 両方 |
| `beacon` | 相手への**送信**を止める(egress) | 送信元がこの機器のとき |
| `syn_flood` / `dns` | **何もしない** | 送信元を偽装できる(なりすまして、他人・自分のゲートウェイを遮断させられる)ため、対応の対象にしない |

* 既定のしきい値: `port_scan` は重大度 HIGH(3)、`bad_ip` と `beacon` は MEDIUM(2)以上。ルールごとに `enabled` / `min_severity` / `ttl_s` を設定できる。
* 同じ相手・同じ向きで有効な遮断があれば、新しく作らない(重複しない)。

### 絶対に遮断しない(`response/safety.py`)

core と responder が、**それぞれ独立に**同じ検査をする。

* 単一のアドレスだけ(ネットワーク全体は遮断しない)。
* 未指定(`0.0.0.0` / `::`)・ループバック・マルチキャスト・リンクローカル・予約済み・ブロードキャストは拒否。IPv4-mapped IPv6 は IPv4 に直してから検査。
* **自動で守るもの**: この機器のアドレス(`/proc/net/fib_trie`、`if_inet6`)・既定ゲートウェイ(`/proc/net/route`、`ipv6_route`)・DNS サーバー(`/etc/resolv.conf`、`/run/systemd/resolve/resolv.conf`)。10 秒ごとに読み直す。
* **設定で足すもの**: `[response] protect = [...]` と、responder の `--protect`。
  **自分が SSH やリモートで入ってくる端末のアドレスは、必ず足すこと**(自己ロックアウト防止の最後の砦)。
* 読み取れないとき(`/proc` が読めない等): 守る対象が分からないので、`netsentinel response facts` が問題を表示する。

### 上限

| 上限 | core(`[response]`) | responder(自前) |
|---|---|---|
| 期限(TTL) | `ttl_s`(1 秒〜7 日) | `--max-ttl`(既定 86400。**超えたら拒否**。切り詰めない) |
| 同時に有効な数 | `max_active`(既定 256、最大 4096) | `--max-entries`(既定 256) |
| 追加の頻度 | `max_per_hour`(既定 60、最大 100000) | `--max-new-per-min`(既定 10) |

* core の上限に当たったときは、**行を作らない**(カウンタと、1 分に 1 回の監査記録 `limit_reached` だけ)。偽装された大量のアラートで DB が膨らまない。

## 4. 提案の状態(状態機械)

```
pending ─approve─▶ approved ─適用─▶ applied ─期限─▶ expired
   │                  │               │ ─unblock─▶ removing ─▶ removed
   └─reject/期限切れ─▶ rejected/expired   failed(再試行の上限)─approve─▶ approved
dry_run(終端)
```

* 更新は **compare-and-set**(`update_action(id, from_statuses, status, ...)`)。2 つのプロセス(CLI と core)が同時に動かしても、二重適用や状態の飛び越えが起きない。
* 適用の失敗(responder が落ちている等)は、指数バックオフで最大 8 回まで再試行し、それでもだめなら `failed`。`failed` は、人が再承認できる。
* `pending_timeout_s` の間に承認されない提案は `expired`。
* すべての変化は `response_audit`(いつ・何が・誰が・詳細)に残る。responder 側も、JSON 行の監査ログ(ロガー `netsentinel.responder.audit`)を書く。

## 5. 使い方(CLI)

```bash
netsentinel response status                  # モード・responder との接続・件数
netsentinel response facts                   # 自動で保護しているアドレス(自分・ゲートウェイ・DNS)
netsentinel response check 203.0.113.9       # このアドレスが遮断できるか(保護に当たらないか)
netsentinel response list --status pending   # 承認待ち(--all: 終わったものも、期間を限らず / --limit)
netsentinel response show 12                 # 1 件の詳細と監査記録
netsentinel response approve 12 13           # 承認(複数可)→ core が responder に適用する
netsentinel response reject 12               # 却下(複数可)
netsentinel response block 203.0.113.9 --dir in --ttl 600 --reason "手動"   # 手動の遮断(承認済みの行を作る)
netsentinel response unblock 12              # 適用中の遮断を外す
netsentinel response audit --action-id 12    # 監査記録(--limit / --action-id)
netsentinel response flush                   # 緊急停止: responder の遮断をすべて外す(DB が無くても動く)
```

* 画面の「対応」タブでは、提案と適用の一覧(直近 7 日)を**見られる**(監査記録は CLI / API)。承認はできない(承認用の CLI コマンドが、文字として表示される)。
* API(読み取り専用): `GET /api/v1/response/actions?since&limit&status&addr`、`GET /api/v1/response/audit?since&limit&action_id`。
  `mode = "off"` のとき 404(`response_disabled`)。

## 6. 導入の手順(おすすめの順序)

1. **WSL2 で nftables が使えるか確かめる(T14-0)**: `sudo nft list ruleset` がエラーにならないこと。
   WSL2 のカーネルに nf_tables が無いと、responder は起動できない(`netsentinel response status` が「responder に接続できない」と表示する)。
2. **まず `dry_run`**: `[response] mode = "dry_run"` で `netsentinel run` を動かし、数日、`netsentinel response list` を眺める。
   「自分が遮断されたら困る相手」(管理端末・NAS・クラウドの API など)が出てきたら、`protect` に足す。
3. **responder を起動して、手動で試す**:
   ```bash
   sudo python3 -m netsentinel.responder --protect 192.168.0.0/24      # 開発時(sudo で起動した人の uid だけが接続できる)
   netsentinel response block 203.0.113.9 --dir out --ttl 120     # mode = "approve" で、手動の遮断を試す
   sudo nft list table inet netsentinel                                 # 入ったこと、期限(timeout)が付いていることを見る
   netsentinel response flush                                           # 全部外れること
   ```
4. **`approve`** で、提案を人が承認する運用にする。
5. 十分に誤検知が少ないことを確かめてから、ルールを絞って(`[response.port_scan] enabled = true` だけ、など)`auto`。

### 本番: systemd

`docs/install.md` の 1 と 3(ユーザー・グループ・agent・core)を済ませてから、このリポジトリのルートで行う。

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin -g netsentinel netsentinel-responder
sudo apt install nftables                                                     # /usr/sbin/nft
sudo cp deploy/netsentinel-responder.service /etc/systemd/system/
sudo nano /etc/systemd/system/netsentinel-responder.service                   # --protect に、自分が入ってくる管理端末のアドレスを書く
sudo systemctl daemon-reload && sudo systemctl enable --now netsentinel-responder
journalctl -u netsentinel-responder -f                                        # 監査ログ(JSON 行)
```

接続を許す相手はユニットの `--allow-user netsentinel`(`netsentinel.service` の `User`)で指定してあり、uid の番号を調べて書き換える必要はない。
core 側に相手の指定は要らない(ソケットのディレクトリは `netsentinel-responder` しか書けないので、ほかのユーザーは偽のソケットを置けない)。

次に、core に対応を使わせる。`/etc/netsentinel/netsentinel.toml` を次のようにして(まず `dry_run`。上の 2 と 4 の順で進める)、core を再起動する。
`approve` / `auto` には保存先(`sqlite` か `postgres`)が要る。

```toml
[storage]
backend = "sqlite"
[response]
mode = "approve"
```

```bash
sudo systemctl restart netsentinel
# responder に直接つなぐ操作(status / flush)は、許可されたユーザー netsentinel で実行する。下の 5 のほかのコマンドも同じ形にする
sudo -u netsentinel /opt/netsentinel/venv/bin/netsentinel response status -c /etc/netsentinel/netsentinel.toml
```

`responder: 接続できます` が出れば完了。出ないときは:

| 見えるもの | 原因 | 対処 |
|---|---|---|
| responder の監査ログに `denied_peer` | 接続してきたユーザーが `--allow-user` に無い | `peer_uid` と `id netsentinel` を比べる。`sudo -u netsentinel` を付ける |
| `設定エラー: ユーザー '…' がこのシステムにありません`(起動しない) | 名前の綴り違い、またはユーザーが無い | `id <名前>` で確かめる |
| `responder: 届きません(…)` | responder が動いていない、または core がグループ `netsentinel` に居ない | `systemctl status netsentinel-responder`、`ls -ld /run/netsentinel-responder` |

以前の版のユニット(`--allow-uid …`)を使っていた場合は、`sudo /opt/netsentinel/venv/bin/pip install .` をやり直してから、ユニットをコピーし直し(`--protect` は書き直す)、
`sudo systemctl daemon-reload && sudo systemctl restart netsentinel-responder`。

| 設定 | 意味 |
|---|---|
| `AmbientCapabilities=CAP_NET_ADMIN` / `CapabilityBoundingSet=CAP_NET_ADMIN` / `NoNewPrivileges=yes` | root でなく、専用ユーザーに CAP_NET_ADMIN だけ。他の特権は得られない |
| `RestrictAddressFamilies=AF_UNIX AF_NETLINK` | 開けるのは、core との Unix ソケットと nft の netlink だけ。TCP/UDP・生ソケットは開けない |
| `ProtectSystem=strict` / `ProtectHome=yes` / `PrivateTmp` / `UMask=0077` | ファイルシステムは基本読み取り専用。書けるのは `/run/netsentinel-responder` だけ |
| `PrivateNetwork` は付けない | ホストの nftables を操作するため |

**状態: 上の手順は、隔離したネットワーク名前空間の中の systemd で確認した(起動・core からの接続・遮断の追加と解除)。実機と WSL2 では未検証**

## 7. 検証

* **本物の nft**(隔離したネットワーク名前空間 `unshare -n` の中): ensure_ready の冪等性・追加/置き換え/削除/一覧/全消去、
  responder をプロセスとして起動してソケット越しに操作(拒否・TTL・頻度制限・flush・status)、
  **実際のカーネルがパケットを落とすこと**(ループバックで、遮断前は届き、遮断後は届かず、解除後にまた届く)。
* **独立した検査**: 安全検査(`safety`)の拒否一覧を、別の実装(オラクル)と総当たりで突き合わせる。プロトコルのファズ(壊れた JSON・巨大メッセージ・未知のキー)。
* **保存**: memory / SQLite(メモリ・ファイル)の**差分テスト**(同じランダムな操作列で同じ結果)と、PostgreSQL 版(`NETSENTINEL_TEST_PG_DSN` があるときだけ)。
* **状態機械**: 許される遷移だけが通ること、compare-and-set の競合、再試行・期限切れ・孤立した遮断(`unknown_entries`)の調停。
* **構造**: `response` は `core` と `ipc` だけに依存、`responder` は `core` / `ipc` / `response` だけ(最小)、
  `response` から `responder` は import しない(特権側の取り込み防止)。
* **UI**: 実ブラウザ(Chromium)で「対応」タブ(敵対的な文字列が実行されない・承認 / 解除のボタンが無い・無効のときの表示)。

### 変異テスト

`response/` と `responder/` と `core/models/response.py` に、機械的な変異を 448 個入れて(比較の向き・境界の ±1・and/or・定数)、テストが落ちるかを調べた。

* 1 周目: 264 個を検出、**184 個が生き残った**。大半は「上限を 1 ずらしても、どのテストも落ちない」境界(TTL の 60 秒・7 日、`max_active` / `max_per_hour` / 4096 / 100000、
  メッセージの 64 KiB、`reason` の 200 文字、再試行の間隔 2→4→…→60 秒と 8 回で諦める、一度に処理する 200 / 500 / 1000 件、60 秒の窓、期限のちょうどの 1 ナノ秒前後、
  ゲートウェイ・IPv6 経路・resolv.conf の読み取りの細部)だった。
* 境界テスト(`test_response_boundaries.py` / `test_response_manager_boundaries.py` / `test_responder_boundaries.py`、計 80 件超)を足して再実行 → **429 / 448 を検出**。
* 残る 19 個は、結果が変わらない書き換えだと確認した: 待ち時間の定数(accept の 0.2 秒など)、`join` の猶予、重複の検査で読む件数の上限 100(同じアドレスの行が 100 を超えない)、
  挿入時に捨てられる id の初期値、`now < 0` と比べる既定値、`split(..., 1)` の最大分割数(先頭だけを使う)、`/proc` の 16 進の底(0 かどうかだけを見る)、型の検査の and/or(どちらでも同じ結果になる分岐)。
* 生き残りのうち、本物の穴だったもの(境界・再試行・カウンタ・読み取り器の細部)は、すべてテストにした。
