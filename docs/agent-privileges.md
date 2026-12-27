# capture-agent の権限設計と起動手順

NetSentinel は、パケットを触る権限を **agent だけ**に与え、解析・保存・Web を担う core は一般ユーザーで動かす。
agent に必要な権限は `CAP_NET_RAW`(AF_PACKET ソケットを作る権限)ただ1つで、root である必要はない。

| 項目 | 内容 |
|---|---|
| agent が持つもの | `CAP_NET_RAW` のみ(root は不要) |
| core が持つもの | なし(AF_PACKET を開こうとすると PermissionError になる ← テストで実証済み) |
| 通信路 | `<run-dir>/control.sock`(JSON 制御)、`<run-dir>/data.sock`(フレーム配送)。AF_UNIX / SEQPACKET |
| 相手の確認 | 両側で `SO_PEERCRED` により接続相手の uid を検査(agent は `--allow-user` / `--allow-uid`、core は `[agent] users` / `uids`) |
| 取れる範囲 | `--allow` で列挙したインターフェースだけ。core は許可外を指定できず、BPF のバイト列も送れない(式だけ送り、agent がコンパイル) |

## 1. 開発時(WSL2 / 手元): sudo で起動

```bash
cd netsentinel
sudo env PYTHONPATH=src python3 -m netsentinel.agent --allow eth0 --allow lo
```

- root で起動した場合、`SUDO_UID` / `SUDO_GID`(= sudo を実行した自分)を、ソケットの所有者と接続許可 uid に自動で使う。
  `SUDO_*` は **euid が 0 のときだけ**信用する(非 root の環境変数は偽装できるため)。
- 起動時に「root で動いています」という警告を出す。開発用と割り切るための印。
- 終了は Ctrl-C(SIGINT)か SIGTERM。ソケットファイルは自動で消える。

別ターミナルの core 側は一般ユーザーのまま `IpcFrameSource("/run/netsentinel")` で接続する。

## 2. root なしで動かす: setcap(実機で検証済み)

ファイルに capability を付けると、**root にならずに** agent を動かせる。注意点が1つある:

> venv の `python` はシンボリックリンクで、`setcap` はリンク先の**実体**に付く(= システムの python 全体に付いてしまう)。
> そのため、**専用のコピー**を作ってそれに付ける。

```bash
# 1) 専用のコピーを作る(venv 内に置く場合)
cp "$(readlink -f .venv/bin/python)" .venv/bin/python-cap
# 2) コピーが venv を見つけられるよう、同じ場所に pyvenv.cfg を置く(.venv/ には元からある)
#    システム python をコピーしただけの場合は、以下のような pyvenv.cfg を同じディレクトリに置く:
#      home = /usr/local/bin          # 元の python があるディレクトリ
#      include-system-site-packages = false
# 3) CAP_NET_RAW だけを付ける
sudo setcap cap_net_raw+ep .venv/bin/python-cap
getcap .venv/bin/python-cap          # => ... cap_net_raw=ep

# 4) 一般ユーザーのまま起動できる
PYTHONPATH=src .venv/bin/python-cap -m netsentinel.agent --allow eth0 --run-dir "$XDG_RUNTIME_DIR/netsentinel"
```

検証の結果(Step 4 の作業環境, Linux 6.x):

- `nobody`(uid 65534)で `python-cap` を実行 → `AF_PACKET` ソケットを作れて `bind("lo")` もできた。
- 同じ `nobody` で普通の python → `Operation not permitted`。
- 上の `python-cap` で動かした agent と、`nobody` の core の組み合わせで、`lo` のフレームが2つ届いた
  (agent の終了コード 0、ソケットも後始末された)。**root は一度も使っていない。**

つまずきやすい点:

- `pyvenv.cfg` が見つからないと `No module named 'encodings'` で起動に失敗する(python の標準ライブラリの場所が分からなくなるため)。
- capability を持つファイルを一般ユーザーが**書き換えられる**場所に置かない(書き換え = 権限の乗っ取り)。root か専用ユーザー所有にして 755 / 644 に。
- 置き場所のディレクトリを、実行するユーザーが辿れること(`/tmp/claude-.../` のような 700 のディレクトリ配下では、別ユーザーは起動できない)。
- `setcap` は一部のファイルシステム(nosuid マウント等)では効かない。

## 3. 本番: systemd

`deploy/netsentinel-agent.service` を使う。要点:

```bash
sudo groupadd --system netsentinel
sudo useradd  --system --no-create-home --shell /usr/sbin/nologin -g netsentinel netsentinel-agent
sudo useradd  --system --home-dir /var/lib/netsentinel --create-home --shell /usr/sbin/nologin -g netsentinel netsentinel
# core を別のユーザーで動かすなら、そのユーザーを netsentinel グループに入れ、agent の --allow-user をその名前にする

sudo install -d -o root -g root -m 755 /opt/netsentinel
sudo python3 -m venv /opt/netsentinel/venv && sudo /opt/netsentinel/venv/bin/pip install .   # root 所有 = 書き換え不可
sudo cp deploy/netsentinel-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now netsentinel-agent
journalctl -u netsentinel-agent -f
```

ユニットが agent を閉じ込めている内容:

| 設定 | 意味 |
|---|---|
| `User=netsentinel-agent` + `AmbientCapabilities=CAP_NET_RAW` | root でなく、専用ユーザーに CAP_NET_RAW だけを渡す(ファイルへの setcap は不要) |
| `CapabilityBoundingSet=CAP_NET_RAW` / `NoNewPrivileges=yes` | 他の capability を後から得られない |
| `RestrictAddressFamilies=AF_PACKET AF_UNIX AF_NETLINK` | 開けるソケットは、キャプチャ・IPC・インターフェース列挙(netlink)だけ。TCP/UDP でデータを持ち出せない |
| `ProtectSystem=strict` / `ProtectHome=yes` / `PrivateTmp` | ファイルシステムは基本読み取り専用。書けるのは `/run/netsentinel` だけ |
| `MemoryDenyWriteExecute` ほか | 実行時のコード注入などの足場を減らす |

**状態: `systemd-analyze verify` でユニットの文法は確認した(検証環境に `/opt/netsentinel` がないため「実行ファイルが無い」とだけ指摘される)。
WSL2 上での実起動は未検証。** WSL2 で試すには `/etc/wsl.conf` に `[boot]` / `systemd=true` を書いて `wsl --shutdown` で再起動する。

### core 側の設定(Step 5 で CLI に組み込む)

agent が `netsentinel-agent` ユーザーで動く場合、core は既定(agent は root か自分自身)では agent を信用しない。
`netsentinel.toml` の `[agent] users = ["netsentinel-agent"]`(同梱の設定に入っている)で明示する。agent 側は `--allow-user netsentinel`(同梱のユニットに入っている)。
手順は `docs/install.md` の 3。
これは意図した挙動で、「ソケットを横取りして偽の agent になる」攻撃を防ぐ(core は agent の uid を確認してから接続を信用する)。

## 4. 失敗したときの見え方

| 状況 | core に見えるもの |
|---|---|
| agent に CAP_NET_RAW が無い | `start` が `AgentError(code="permission_denied")`。メッセージに CAP_NET_RAW と対処(sudo / setcap)が出る |
| `--allow` に無いインターフェース | `not_allowed` |
| 不正なフィルタ式 | `invalid_filter`(どこが悪いかのメッセージ付き) |
| core が落ちた / 接続が切れた | agent は**キャプチャを止める**(`stop_reason=control_disconnected`)。誰も見ていない通信を取り続けない |
| `--allow-user` / `--allow-uid` に無いユーザーが接続 | 接続直後に切断(ログに uid が残る) |

## 5. 受信リング(mmap)— 追加の権限は要らない(Step 12)

agent は既定で **`PACKET_RX_RING`(TPACKET_V3 の mmap リング、16 MiB)** で受信する(`--ring-mb N`、0 で従来のソケット方式)。
リングの大きさはカーネルの `net.core.rmem_max` に縛られないので、root の sysctl を変えなくても、負荷時の取りこぼしが大きく減る(`docs/performance.md`)。

- 必要な権限は従来と同じ **CAP_NET_RAW だけ**。mmap は書き込み可・実行不可の共有メモリなので、systemd の `MemoryDenyWriteExecute=yes` とも両立する。
- メモリは、リングの大きさ(既定 16 MiB)ぶんをカーネルが確保する。
- 確保できない環境(古いカーネル・メモリ不足・コンテナの制限)では、**警告を出して自動で従来のソケット方式に切り替える**(監視は止まらない)。
  起動ログの `mmap 受信リング(TPACKET_V3, ...)でキャプチャします` / `通常のソケット受信に切り替えます` で、どちらで動いているか分かる。
- ソケット方式に切り替わった場合は、`sysctl net.core.rmem_max` が小さいと取りこぼしやすい(`kernel_drops` が増える)。

## 6. responder(Step 14): CAP_NET_ADMIN は、別の小さなプロセスにだけ

遮断(nftables の操作)には CAP_NET_ADMIN が要る。これを core にも agent にも**渡さない**。専用の `netsentinel.responder` が持つ。

| プロセス | 持つ capability | 開けるソケット |
|---|---|---|
| agent | CAP_NET_RAW | AF_PACKET / AF_UNIX / AF_NETLINK |
| core | なし | AF_UNIX / AF_INET / AF_INET6 |
| responder | CAP_NET_ADMIN | AF_UNIX / AF_NETLINK |

responder は、core を信用せず、安全検査・TTL・同時数・頻度の上限を自分で強制する。nft は絶対パス・引数配列・シェル無しで呼ぶ。
構造試験(`test_architecture.py`)が、responder の import を `core` / `ipc` / `response` に限り、`response`(core 側)から `responder` を import できないことを保証する。
手順・ユニット・導入の順序(`dry_run` から)は **`docs/response.md`**。
