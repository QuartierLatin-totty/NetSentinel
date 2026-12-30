# 導入手順(v1)と、v1 の基準の達成状況(Step 23)

1 台の Linux に入れて、設定ファイルなしの既定値で動かし、数日〜数週間つけっぱなしにするための手順。
agent(特権)と core(一般ユーザー)の 2 つのプロセスで動く。詳細は `docs/agent-privileges.md`(agent)と `docs/service.md`(core)。

## 0. 前提

| 項目 | 必要なもの |
|---|---|
| OS | Linux(Ubuntu 24.04 で確認。WSL2 でも動くが、見えるのは WSL 内の通信だけ) |
| Python | 3.12 以上(標準ライブラリだけ。追加の依存なし) |
| CPU / メモリ | 2 vCPU 以上。RAM は、既定で約 **300 MB**(agent + core のピークの上限 + OS の余裕)、小型プロファイルで約 **200 MB**(下の 5) |
| ネットワーク | 監視するインターフェース(1GbE / 仮想 NIC)。ミラーポートに接続する場合は、そのインターフェースを指定 |

## 1. 入れる

agent と core は、**別々の専用ユーザー**で動かす。

| 名前 | 種類 | 役割 |
|---|---|---|
| `netsentinel-agent` | ユーザー | agent を動かす。権限は `CAP_NET_RAW` だけ(systemd が渡す) |
| `netsentinel` | ユーザー | core を動かす。特権なし。DB は `/var/lib/netsentinel` |
| `netsentinel` | グループ | 上の 2 人が所属する。agent のソケット(`/run/netsentinel`)に入れるのは、このグループだけ |

```bash
sudo groupadd --system netsentinel
sudo useradd  --system --no-create-home --shell /usr/sbin/nologin -g netsentinel netsentinel-agent
sudo useradd  --system --home-dir /var/lib/netsentinel --create-home --shell /usr/sbin/nologin -g netsentinel netsentinel
sudo install -d -o root -g root -m 755 /opt/netsentinel
sudo python3 -m venv /opt/netsentinel/venv
sudo /opt/netsentinel/venv/bin/pip install .            # このリポジトリのルートで(root 所有 = 書き換え不可)
```

## 2. 設定ファイルなしで、まず動かす(確認)

```bash
# 端末 1(特権): agent。監視するインターフェースだけを許可する
sudo /opt/netsentinel/venv/bin/python -m netsentinel.agent --allow eth0 --allow-user "$(id -un)" --ring-mb 16
# 端末 2(一般ユーザー): core。設定ファイルは要らない(-i でインターフェースを指定するだけ)
/opt/netsentinel/venv/bin/netsentinel live -i eth0                      # 画面で見る
/opt/netsentinel/venv/bin/netsentinel run  -i eth0                      # 常駐サービスとして(保存先なし = 画面と API のためだけ)
```

これは手動で動かす確認で、agent は sudo(root)で動く。3 の設定ファイル(`[agent] users` 入り)を置いたあとは、`netsentinel run` がそれを読み、
root の agent を信用しない。手動の確認は 3 より先に行う。

保存(再起動をまたぐ「初めて」の記録・アラート・フロー)を使うなら、設定ファイルに保存先だけ書く(同梱の設定ファイルは SQLite にしてある):

```toml
# /etc/netsentinel/netsentinel.toml(変えたい行だけ書けばよい。他は既定値)
[agent]
iface = "eth0"
# users = ["netsentinel-agent"]   # 3 の systemd 構成で使うなら、この行が必要(上の手動の確認では書かない)
[storage]
backend = "sqlite"          # /var/lib/netsentinel/netsentinel.db(0600 で作られる)
```

`netsentinel config check -c /etc/netsentinel/netsentinel.toml` で、構文・未知のキー・範囲・権限を確かめられる
(未知のキーや範囲外の値は、起動時にも `exit 78` で止まる。黙って動き続けない)。

## 3. 常駐させる(systemd)

1 の手順(ユーザーの作成とインストール)を済ませてから、このリポジトリのルートで行う。

```bash
IFACE=eth0                      # 監視するインターフェース名(`ip -br link` で確認して書き換える)

sudo cp deploy/netsentinel-agent.service deploy/netsentinel.service /etc/systemd/system/
sudo install -d -o root -g netsentinel -m 0750 /etc/netsentinel
sudo install -o root -g netsentinel -m 0640 deploy/netsentinel.toml /etc/netsentinel/netsentinel.toml

# インターフェース名は、agent(許可する IF)と core(監視する IF)の 2 か所に同じものを書く
sudo sed -i "s/--allow eth0 /--allow $IFACE /" /etc/systemd/system/netsentinel-agent.service
sudo sed -i "s/^iface = \"\"/iface = \"$IFACE\"/" /etc/netsentinel/netsentinel.toml

# 起動前の検査(指定したユーザーが無い、キーの綴りが違う、などはここで分かる)
sudo -u netsentinel /opt/netsentinel/venv/bin/netsentinel config check -c /etc/netsentinel/netsentinel.toml

sudo systemctl daemon-reload
sudo systemctl enable --now netsentinel-agent netsentinel
```

同梱の設定ファイルは、SQLite(`/var/lib/netsentinel/netsentinel.db`)に保存する。上限は 2 GB、宛先の名前を含む記録は 30 日、アラートは 90 日。
LAN のほかの人の通信も記録されうるので、期間・容量の変え方と、保存しない設定(`backend = "none"`)を **`docs/storage.md`** で確かめること。
以前の版から更新するときは、`docs/storage.md` の 5 を先に読む(古いデータが消えることがある)。

### 3.1 接続の許可設定

agent と core は、互いに相手のユーザーを確かめる(`SO_PEERCRED`)。同梱のファイルは**ユーザー名**で指定してあるので、uid の番号を調べて書き換える必要はない。

| 何を許可するか | 書く場所 | 値 |
|---|---|---|
| agent が受け付ける core | `netsentinel-agent.service` の `ExecStart` | `--allow-user netsentinel`(`netsentinel.service` の `User`) |
| core が信用する agent | `netsentinel.toml` の `[agent]` | `users = ["netsentinel-agent"]`(`netsentinel-agent.service` の `User`) |

* ユーザー名を変えるときは、この表の 2 か所と、それぞれのユニットの `User` をそろえる。
* 指定した相手**だけ**を許可する(root も含まれない)。数値の `--allow-uid` / `uids` もそのまま使え、名前と併用すると両方を許可する。
* 無いユーザー名を書くと、起動しない(agent は終了コード 2、core は 78。どちらも再起動を繰り返さない)。
* 以前の手順で入れた場合: `/etc/systemd/system/netsentinel-agent.service` の `--allow-uid …` を `--allow-user netsentinel` に置き換え、
  `/etc/netsentinel/netsentinel.toml` の `[agent]` に `users = ["netsentinel-agent"]` を書く。そのあと `sudo /opt/netsentinel/venv/bin/pip install .` をやり直してから、
  `sudo systemctl daemon-reload && sudo systemctl restart netsentinel-agent netsentinel`。

### 3.2 起動の確認

```bash
systemctl is-active netsentinel-agent netsentinel       # どちらも active
journalctl -u netsentinel -b | grep "取り込みを開始しました"   # この行が出れば、agent につながって取り込んでいる
systemctl status netsentinel | grep Status              # 「監視中: <IF>」。「agent の接続待ち」なら、まだつながっていない
```

agent が居なくても core は起動して待つ(`active` になる)。`active` だけでは、取り込めているとは限らない。

LAN でグローバル IPv6(`2` か `3` で始まるアドレス)を使っているなら、内部の範囲に入ったかも確かめる。

```bash
ip -6 addr show dev "$IFACE" scope global                                   # この IF のアドレス
journalctl -u netsentinel -b | grep "IPv6 のプレフィックス"                  # 「内部として扱います: …」が出る
```

出ない・警告が出るときは、`[detect] home_nets` にプレフィックスを書く(`docs/detect.md` の「内部の範囲とグローバル IPv6」)。
手動で `netsentinel live` や `pcaptool record` をこの agent につなぐには、agent の許可ユーザーである `netsentinel` で実行し、agent の uid を渡す
(agent は同時に 1 つの core だけを相手にするので、先に `sudo systemctl stop netsentinel` で core を止める):

```bash
sudo -u netsentinel /opt/netsentinel/venv/bin/netsentinel live -i "$IFACE" --agent-uid "$(id -u netsentinel-agent)"
```

### 3.3 つながらないとき

```bash
journalctl -u netsentinel -u netsentinel-agent -b -n 50
```

| ログに出る内容 | 原因 | 対処 |
|---|---|---|
| agent: `許可されていない接続を拒否しました (uid=…)` | core のユーザーが、agent の `--allow-user` に無い | `id netsentinel` の uid とログの uid を比べ、agent のユニットを直す |
| core: `想定外のユーザー(uid=…)で動いています` | agent のユーザーが、`[agent] users` に無い | `[agent] users` を agent のユニットの `User` に合わせる |
| `ユーザー '…' がこのシステムにありません` | 名前の綴り違い、または 1 の `useradd` をしていない | `id <名前>` で確かめる |
| core: `agent に接続できません(…)` の末尾が `Permission denied` か `No such file or directory` | core がグループ `netsentinel` に入っていない、または agent が動いていない | `id netsentinel`、`systemctl status netsentinel-agent`、`ls -ld /run/netsentinel` |

| ユニットの安全網 | 値 | 意味 |
|---|---|---|
| core `MemoryMax` | 450 MB | 何かの不具合でメモリが増え続けても、機器全体を巻き込まずに止めて再起動する(`Restart=on-failure`)。上限は、下の 4 の最悪値(約 220 MB)の 2 倍あり、ふつうは届かない |
| agent `MemoryMax` | 150 MB | 同上(agent の実測は 30〜46 MB) |

## 4. メモリの見積もり(v1 の基準)

**数字は `netsentinel bench --service`(本物の Service に SQLite・API つきで流す)と、実際の agent(`lo`)の測定。根拠と手順は `docs/performance.md` 3.12。**

| 状況 | core の RSS | agent の RSS(リング 16 MiB / 8 MiB) | 合計 | 基準 |
|---|---|---|---|---|
| 起動直後(何も流れていない) | 約 31 MB | 約 20 MB | 約 50 MB | — |
| 定常(普段の通信。実測: `lo`・20,000 pps・2,000 フロー) | 54 MB(小型 45 MB) | 38 / 32 MB | **92 MB(小型 76 MB)** | 150 MB 以下(小型 100 MB 以下) |
| 攻撃中(1 種類の攻撃が上限まで) | 100〜126 MB(小型 62〜92 MB) | 46 / 32 MB | 約 146〜172 MB(小型 94〜124 MB) | 250 MB 以下 |
| **すべての上限を同時に埋めた最悪** | 約 219 MB(小型 159 MB) | 46 / 32 MB | 約 265 MB / 約 191 MB | (参考。実際には起きにくい) |

メモリを決めるのは、**覚える量の上限**(フロー表 5 万本・解析待ちキュー 16 MiB・DB 待ちキュー 2 万行・「初めて」の記録 5 万件・JA4 の記録 2 万件・各検知器の表)だけ。
どれも、攻撃者がどれだけ偽の通信を送っても、上限で止まって古いものから忘れる(忘れた件数は数えられる)。上限を超えた入力は、捨てて数えて、健全性に出る。

## 5. 小型機(RAM が少ない)

```bash
netsentinel config example --profile small          # 小型プロファイル(覚える量だけを小さくした、短い TOML)を出す
sudo install -o root -g netsentinel -m 0640 deploy/netsentinel-small.toml /etc/netsentinel/netsentinel.toml   # そのまま使うなら
# 小型の TOML には [agent] が無いので、接続先の指定を足す(足さないと core が agent を信用しない)
printf '\n[agent]\niface = "%s"\nusers = ["netsentinel-agent"]\n' "$IFACE" | sudo tee -a /etc/netsentinel/netsentinel.toml
# agent のユニットを --ring-mb 8 にする(agent のメモリが約 14 MB 減る)
```

小型プロファイルは検知器の種類としきい値を変えない(覚えておける量だけが小さい)。代わりに、フロー表が 2 万本・解析待ちが 8 MiB なので、
**取りこぼしの余裕は小さい**: 負荷が高い環境では `netsentinel soak` の取りこぼしを必ず確認する(5.1)。

## 6. 動いていることを確かめる

| 見るもの | コマンド / 場所 | 正常な状態 |
|---|---|---|
| 健全性 | 画面の「概要」/ `GET /api/v1/health` | `OK`(見えていない入力・取りこぼし・DB の停止は、ここに理由つきで出る) |
| 取りこぼし | 画面の健全性 / `netsentinel soak` の「取りこぼし」 | 0(超える入力では件数が出る) |
| 1 日以上 | `netsentinel soak --token-file FILE --duration 24h --interval 30s --csv soak.csv` | `合格`(メモリ・fd・スレッド・取りこぼし) |
| 7 日 | 同じコマンドを `--duration 168h` で、**利用者の環境で** | 同上。この環境では 7 日を実時間では回せないので、7 日ぶんの仮想時間の試験(下の 7)で代える |
| DB | `netsentinel db status` | スキーマが最新(更新後は `netsentinel db migrate`) |

## 7. v1 の基準(「到達目標」シート)の達成状況

| 基準 | 結果 | 確認の方法 |
|---|---|---|
| 設定ファイルなしで起動 | ✅ `netsentinel run -i eth0` で起動(保存先なし)。保存先だけ書けば、再起動をまたぐ | `tests/unit/test_service.py`、2 の手順 |
| 30k pps(混合)で取りこぼし 0 | ✅ 実際の agent + core(`lo`、30,000 pps・1,400 B)で 0 / 0 / 0(Step 15 の測定。Step 23 で解析待ちキューの上限を足したあとも、単体試験と bench の保存則で確認) | `docs/performance.md` 3.6、3.12 |
| メモリ 定常 150 MB / ピーク 250 MB 以下 | 定常(実測 92 MB)・攻撃 1 種類(最大 172 MB)は ✅。すべての上限を同時に埋めた最悪(理論上)は約 265 MB で、**約 15 MB 超える**(小型プロファイルなら約 191 MB) | `docs/performance.md` 3.12 |
| 小型プロファイル 定常 100 MB 以下 | ✅ 実測 76 MB(agent 32 + core 45。リング 8 MiB) | `docs/performance.md` 3.12 |
| 7 日つけっぱなしでメモリが増え続けない | ✅ 仮想 8 日ぶん(350 万フレーム、時間は 5 pps で進める)で、後半の RSS の増加は +0.9 MB。**実時間での 7 日は利用者の環境で** | `netsentinel bench -s mixed -n 3500000 --pps 5`、6 の `soak` |
| 再起動しても「初めて」が大量に出ない | ✅ 800 ホスト × 相手の記録が全部読み戻され、同じ通信で書き直しも増減も起きない | `tests/unit/test_resilience.py`、`tests/unit/test_history.py` |
| DB 停止・agent 再起動・偽装パケットで上限が保たれる | ✅ DB が落ちたまま攻撃を受けても、保存待ちは上限で止まり、解析は 1 フレームも減らず、健全性に `storage_down` が出る | `tests/unit/test_resilience.py`、`test_service.py`、`test_reconnect.py` |
| 依存なしで動く | ✅ 標準ライブラリだけ | `pyproject.toml` |
