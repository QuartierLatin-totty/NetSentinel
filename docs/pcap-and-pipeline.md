# pcap 入出力とパイプライン(Step 5)

```
                         ┌──────────────── core(一般ユーザー)────────────────┐
 agent ──IPC──▶ IpcFrameSource ─┐                                              │
                                ├─▶ Pipeline ─▶ PcapSink ─▶ *.pcap / *.pcapng  │
 *.pcap ───────▶ PcapFileSource ┘   (キュー)   ─▶ (Step 6 以降: 解析器 …)     │
                         └──────────────────────────────────────────────────┘
```

下流は `FrameSource` / `FrameSink` の2つの Protocol しか知らない。ライブでもファイルでも同じコードが動く
(= 保存した通信での再現・回帰テスト・オフライン解析ができる)。

## パッケージと依存ルール(`tests/unit/test_architecture.py` で機械検査)

| パッケージ | 役割 | 依存してよい先 |
|---|---|---|
| `pcap` | `PcapReader` / `PcapWriter` / `PcapNgWriter` / `PcapFileSource` / `PcapSink` | core のみ |
| `pipeline` | `Pipeline`(source → キュー → sink 群) | core のみ |
| `bpf.FrameFilter` | 保存済みフレームへの BPF 式の適用(Python のインタプリタ) | core |
| `cli` | `pcaptool`(info / filter / record)。core 側の組み立て役 | core, bpf, ipc, pcap, pipeline(capture は使わない) |

`pcap` は BPF を知らない: フィルタは `frame_filter: RawFrame -> bool` として注入される。

## 対応する形式

| | classic pcap | pcapng |
|---|---|---|
| 読み | ○ リトル/ビッグ × µs/ns の4種のマジック | ○ SHB/IDB/EPB、複数セクション、if_tsresol(10^-n・2^-n)、if_tsoffset、if_name、epb_flags |
| 書き | ○ 既定はナノ秒(`nanosecond=False` で µs) | ○ ナノ秒、インターフェース名、方向 |
| 方向(IN/OUT)・インターフェース名 | **保存できない**(形式にない)。読むと OTHER / "" | 保存される |
| ifindex | 保存されない(読むと 0) | ファイル内の番号(出現順)。元の ifindex そのものは戻らない |
| リンク層 | Ethernet(1)、RAW(101 / 228 / 229) | 同。IDB ごと |
| 未対応のリンク層 | 開く時にエラー | そのインターフェースのフレームを読み飛ばし、`skipped` に数える |
| SPB(時刻なし) | - | 読み飛ばして `skipped` に数える |

**方向と名前を残したいなら pcapng**(`--format pcapng`)。他のツール(Wireshark など)で開きたいだけなら pcap で足りる。

### 信頼できないファイルを読むときの方針

- 壊れた形式は `PcapError`(それ以外の例外は出さない)。ランダムに壊した 4,500 ファイルでテスト済み。
- 1レコード 256 KiB(libpcap と同じ)・pcapng の1ブロック 16 MiB を超える長さの宣言は、**読む前に**拒否する(巨大メモリ確保の攻撃を防ぐ)。
- 末尾が途中で切れているファイル(記録中にプロセスが死んだ等)は、完全なレコードまでを返して `truncated=True`。`info` が警告を出す。
- `incl_len > orig_len` など矛盾するレコードは拒否する。

### 書き出しの方針(個人情報を含みうるデータの扱い)

- ファイルは **0600**、新規に作るディレクトリは **0700**。
- **既存のファイルは上書きしない**(`PcapError`)。連番モードは、既存の最大番号の続きから振る。
- 保存量の上限を最初から持つ: `max_bytes_per_file` と `max_files`(古いファイルから自動削除)。
  上限なしで使うのは、ファイル変換のように入力が有限のときだけにする。
- 保存するバイト数はキャプチャ時の `--snaplen` で決まる(ヘッダだけでよければ 64〜128 程度)。ペイロードを残さないのが既定の姿勢。
- 保存の時刻範囲は 1970〜2106 年(32 ビット秒)。外れると `PcapError`。

## Pipeline

| 項目 | 動作 |
|---|---|
| 構造 | reader スレッドが source を読み続けてキューへ。呼び出しスレッドがキューから sink に配る |
| `overflow="drop"` | キュー満杯ならそのバッチを捨てて数える(ライブ向け。agent との間を詰まらせない) |
| `overflow="block"` | 満杯なら待つ(ファイル変換向け。1つも失わない) |
| 会計 | `frames_in == frames_out + frames_dropped`(乱数ワークロードを含むテストで検証) |
| sink の失敗 | 数えて続行。連続 5 回で、その sink だけを外す。他の sink は無傷 |
| source の異常終了 | キューに残った分を sink に渡し切り、sink を close してから、例外を再送出 |
| 停止 | `stop()`(シグナルハンドラから呼べる)。`stopper=source.stop` を渡すと、停止処理の間も読み続けるので、agent の最終バッチ(取りこぼし数)を落とさない |
| 取りこぼしの全体像 | `PipelineStats.total_drops` = カーネル + agent + core キュー |

CLI は、パイプラインが隔離した sink の失敗を**失敗として報告**する(終了コード 1)。

## pcaptool

```bash
# ファイルの要約(特権不要)
python -m netsentinel.cli.pcaptool info capture.pcap

# BPF 式で絞り込んで別ファイルへ(特権不要。形式変換も兼ねる)
python -m netsentinel.cli.pcaptool filter in.pcap out.pcapng -f "tcp port 443" --format pcapng

# agent 経由で記録(core は一般ユーザー。agent は別ターミナルで sudo 起動しておく)
sudo env PYTHONPATH=src python3 -m netsentinel.agent --allow eth0 &
PYTHONPATH=src python3 -m netsentinel.cli.pcaptool record -i eth0 -o cap/lan.pcapng --format pcapng \
    --snaplen 128 -f "not port 22" --duration 60 --max-bytes 50000000 --max-files 10
```

`record` は Ctrl-C(SIGINT/SIGTERM)で正常終了し、最後に保存数と取りこぼし(カーネル / agent / core キュー)を表示する。
agent が途中で落ちた場合も、そこまでの分は保存され、終了コードは 1。

## 性能(作業環境: 2 vCPU のサンドボックス、Python 3.13、20 万フレーム・平均約 570 B)

| 処理 | フレーム/秒 | MB/秒 |
|---|---:|---:|
| pcap 書き込み | 76 万 | 347 |
| pcap 読み取り(`PcapReader`) | 51 万 | 231 |
| pcapng 書き込み | 35 万 | 157 |
| pcapng 読み取り | 20 万 | 93 |
| `PcapFileSource`(pcap) | 47 万 | 213 |
| Pipeline: pcap → `PcapSink`(2スレッド+キュー込み) | 16 万 | 73 |
| オフライン BPF(`tcp port 443`) | 約 27 万※ | - |

※ フィルタ単体の測定(ファイル読み込みを除く)。インタプリタの毎回の検証を省く `validated=True` の追加で、約5倍速くなった(約5万 → 約27万/秒)。

ライブの上限(`docs/performance.md`: 約 8 万フレーム/秒)より、ファイルの読み書きとパイプラインのほうが速い。
ライブでの律速は agent の受信ループで、保存側ではない。数値は環境依存の目安。

## 次の Step への引き継ぎ

- Step 6(パーサ): `FrameSink` を実装する解析器を、`Pipeline` の sink として並べる。入力は `RawFrame`(+ link_type)。
  テストデータは `PcapFileSource` で流せる(保存した pcap がそのまま回帰テストの入力になる)。
- Step 7(CLI): `cli/pcaptool.py` の `record` の組み立て方(source → pipeline → sinks、停止処理)を製品の CLI に引き継ぐ。
  agent 専用ユーザーで動かす場合の `--agent-uid` は、設定ファイルから渡せるようにする。
