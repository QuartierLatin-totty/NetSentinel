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
sudo /opt/netsentinel/venv/bin/python -m netsentinel.agent --allow eth0 --allow-uid $(id -u) --ring-mb 16
# 端末 2(一般ユーザー): core。設定ファイルは要らない(-i でインターフェースを指定するだけ)
/opt/netsentinel/venv/bin/netsentinel live -i eth0                      # 画面で見る
/opt/netsentinel/venv/bin/netsentinel run  -i eth0                      # 常駐サービスとして(保存先なし = 画面と API のためだけ)
```

保存(再起動をまたぐ「初めて」の記録・アラート・フロー)を使うなら、設定ファイルに保存先だけ書く(既定の保存先は SQLite):

```toml
# /etc/netsentinel/netsentinel.toml(変えたい行だけ書けばよい。他は既定値)
[agent]
iface = "eth0"
[storage]
backend = "sqlite"          # /var/lib/netsentinel/netsentinel.db(0600 で作られる)
```

`netsentinel config check -c /etc/netsentinel/netsentinel.toml` で、構文・未知のキー・範囲・権限を確かめられる
(未知のキーや範囲外の値は、起動時にも `exit 78` で止まる。黙って動き続けない)。

## 3. 常駐させる(systemd)

```bash
sudo cp deploy/netsentinel-agent.service deploy/netsentinel.service /etc/systemd/system/
sudo install -d -o root -g netsentinel -m 0750 /etc/netsentinel
sudo install -o root -g netsentinel -m 0640 deploy/netsentinel.toml /etc/netsentinel/netsentinel.toml   # 編集して使う
# agent のユニットの --allow eth0 / --allow-uid(core を動かすユーザーの uid)を、自分の環境に合わせる
sudo systemctl daemon-reload && sudo systemctl enable --now netsentinel-agent netsentinel
journalctl -u netsentinel -f                                            # 「取り込みを開始しました」が出れば動いている
```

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
sudo cp deploy/netsentinel-small.toml /etc/netsentinel/netsentinel.toml   # そのまま使うなら(iface は -i か [agent] で足す)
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
