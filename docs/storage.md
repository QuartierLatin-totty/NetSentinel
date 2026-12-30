# 保存(DB)・容量・バックアップ・更新

## 1. 保存先の選び方

| `[storage] backend` | 用途 |
|---|---|
| `sqlite` | **標準**。出荷時の設定(`netsentinel config example`・`deploy/netsentinel.toml`)はこれ。DB サーバーは要らない。ファイル 1 つ |
| `postgres` | 任意。複数のセンサーや大きな規模で、まとめて管理したいとき |
| `memory` | テスト用(再起動で消える) |
| `none` | 何も保存しない。**設定ファイルを置かずに起動したときは、これ**(`/var/lib/netsentinel` の権限が無いユーザーでも、すぐ確かめられるように) |

## 2. 何を、どのくらい持つか

LAN 全体を見る前提なので、**自分以外の人の通信も記録されうる**。宛先が分かる情報は短めにしてある。ペイロードは保存しない。

| 記録 | 中身 | 出荷時の期間 |
|---|---|---|
| フロー | IP アドレス・ポート・量・時刻 | 30 日(`flows_days`) |
| 「初めて」の記録・TLS・1 時間の要約 | **宛先の名前(SNI・ドメイン)**・JA4 | 30 日(`history_days`) |
| アラート | 検知の内容(宛先を含みうる) | 90 日(`alerts_days`) |
| 健全性イベント | いつ見えていなかったか | 180 日(`events_days`) |
| 分ごとの通信量 | 合計の数字だけ | 365 日(`traffic_days`) |
| 対応の記録と監査 | 遮断の履歴 | 365 日(`response_days`) |

`history_days` を短くすると、その期間より長く現れなかった相手は、次に現れたとき「初めて」に戻る。

## 3. 容量の上限

```toml
[storage.retention]
max_size_mb = 2048    # 保存するデータの上限(MB)。0 = 上限なし。指定するなら 64 以上
min_free_mb = 512     # ディスクの空きがこれを切ったら警告(SQLite のみ)。0 = 調べない
```

約 30 秒ごとに大きさを調べ、上限の **90% を超えたら 80% まで**、古いものから消す。順番は DB の種類に依らない:

1. フロー → 2. 健全性イベント → 3. 分ごとの通信量 → 4. アラート → 5. 「初めて」などの学習の記録

前の種類が空になるまで、次には手を付けない。対応(遮断)の記録と監査は、容量のためには消さない。
消した件数はログに出る。状態は `/api/v1/status` の `service.storage`(`used_bytes` / `max_bytes` / `free_disk_bytes` / `trimmed`)と `netsentinel db status` で見られる。

健全性の警告:

| コード | 意味 |
|---|---|
| `storage_low_disk` | DB を置いたディスクの空きが `min_free_mb` を切った |
| `storage_over_limit` | 消せるものを消しても、上限に収まらない(`max_size_mb` が小さすぎる) |

目安(この開発環境で 50 万フローを入れた測定): SQLite は 1 フロー 160〜200 バイト前後で、2 GB に 1,000 万件程度。PostgreSQL は約 2 倍の大きさになる。
IPv6 や通信の内容で変わるので、実際の大きさは `db status` で確かめる。

### SQLite

- 新しく作った DB は `auto_vacuum = INCREMENTAL`: 消した分がディスクに戻る。
- 追加の歯止めとして、DB のファイルは「上限 − 余裕」より大きくならないようにしてある(余裕は、64 MB と上限の 1/16 の小さいほう。スキーマの更新中だけは外す)。
  そこに達すると書き込みは一時的な失敗になり、削除が追いつけば再開する。上限には一時ファイル(`-wal`)の分も含めて考えるが、厳密な保証ではない(数十 MB の超過はありうる)。
- **この版より前に作った DB** は、行を消してもファイルが小さくならない(空いた場所は再利用するので、それ以上は増えにくい)。
  ファイルが上限より大きいままのときは、サービスを止めて `netsentinel db compact` を実行する(作り直しの間、DB と同じくらいの空きが要る)。
- **ディスクが完全に満杯になると、削除もできない**(削除にも少しの空きが要る)。取り込みと画面は続き、保存は失敗して数えられる。空きを作れば自動で再開する。
  `min_free_mb` の警告が出た時点で対処する。ディスクが小さい機器では `max_size_mb` を小さくする(`config check` が、足りないときに知らせる)。

### PostgreSQL

- 大きさは「生きている行数 × 1 行の大きさ」の**見積もり**(実測との差は、測定では 6%)。DELETE してもファイルはすぐには縮まず、autovacuum が空きを再利用する。
  ディスクを返したいときは `VACUUM FULL`(表をロックする)。
- DB が別の機械にありうるので、ディスクの空きは調べない。PostgreSQL 側で監視する。

## 4. バックアップと復元

### SQLite

サービスを動かしたまま写しを作れる。DB は `netsentinel` ユーザーの持ち物(0600)なので、そのユーザーで実行する。

```bash
sudo -u netsentinel /opt/netsentinel/venv/bin/netsentinel db backup \
    -c /etc/netsentinel/netsentinel.toml /var/lib/netsentinel/backup-$(date +%Y%m%d).db
```

同じディスクの中の写しは、ディスクの故障には役立たない。別の場所へ移すこと。写しには通信の記録がそのまま入っているので、扱いに注意する。
写しは上限(`max_size_mb`)の対象外なので、古い写しは自分で消す。

復元:

```bash
sudo systemctl stop netsentinel
cd /var/lib/netsentinel
sudo mv netsentinel.db netsentinel.db.old
sudo rm -f netsentinel.db-wal netsentinel.db-shm      # 古い DB の一時ファイルを、写しと混ぜない
sudo install -o netsentinel -g netsentinel -m 0600 backup-20270101.db netsentinel.db
sudo systemctl start netsentinel
```

### PostgreSQL

`pg_dump -Fc` で取り、`pg_restore` で戻す。`db backup` / `db compact` は使えない。

## 5. 更新の手順

1. **先にバックアップを取る**(上の `db backup`。古い版には無いので、サービスを止めて `.db` / `.db-wal` / `.db-shm` を写す)。
2. `sudo systemctl stop netsentinel`
3. 新しい版を `pip install`(`docs/install.md` の 1)
4. `netsentinel config check -c /etc/netsentinel/netsentinel.toml`
5. `sudo systemctl start netsentinel`(スキーマは起動時に更新される)

### この版への更新で変わること

スキーマは変わらない(version 7 のまま)。今の設定ファイルに**書いてある値はそのまま**効く。書いていない項目には新しい既定値が効くので、**起動の約 30 秒後に古いデータが消えることがある**。

| 項目 | 以前の既定 | 新しい既定 |
|---|---|---|
| `history_days` | 90 | 30 |
| `alerts_days` | 365 | 90 |
| `max_size_mb` | なし | 2048(超えていれば、古いフローから消す) |

以前の出荷時の設定ファイルをそのまま使っている場合、`backend = "none"`・`history_days = 90`・`alerts_days = 365` が書かれている。
保存を始めるには `backend = "sqlite"` に、新しい期間にするには 2 つの日数を書き換える。
以前の版に戻すときは、設定ファイルから `max_size_mb` と `min_free_mb` を消す(以前の版は、知らないキーで起動を止める)。

## 6. 保存層の境界(DB や実装言語を差し替えるとき)

- 解析・検知・API は、`core/interfaces.py` の `Repository` だけを使う(`tests/unit/test_architecture.py` が依存の向きを検査する)。
- 容量の方針(`storage/capacity.py`)と保存期間(`storage/retention.py`)は、`usage` / `purge_batch` / `reclaim_space` だけに頼る。
  DB ごとの違いは「使用量の計算・領域の返却・写し・作り直し」で、`storage/sql.py` に閉じ込めてある。
- 別の実装(例: Rust)が守る契約:
  - スキーマ: `storage/schema.py` の migration。適用済みの SQL はチェックサムで照合するので、既存の DB を引き継ぐには同じ SQL 文が要る。
  - 値の形: 時刻はナノ秒の整数、フローのアドレスはバイト列。TEXT の列の NUL(と UTF-8 にできない文字)は、`\x00` のような見える表記に置き換えて保存・検索する(JSON の中は元のまま)。
  - 振る舞い: 契約テスト(`tests/unit/test_storage_contract.py`、`test_storage_alerts.py`、`test_storage_capacity.py`)。
