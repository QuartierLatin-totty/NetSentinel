"""レイヤー間の抽象インターフェース(Protocol)。

実装クラスはこれを継承する必要はない(構造的部分型)。メソッドの形が合っていればよい。
こうしておくと、実装側は core 以外を import せずに済み、テスト用のダミー実装も作りやすい。
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from netsentinel.core.models import (
    ActionRecord,
    Alert,
    AuditEntry,
    CaptureStats,
    FlowQuery,
    FlowRecord,
    FrameBatch,
    FrameSourceStats,
    HealthEvent,
    HostHourRow,
    PacketSummary,
    RawFrame,
    RunInfo,
    SeenRow,
    Suppression,
    TlsRow,
    StorageCounts,
    StorageUsage,
    TrafficPoint,
    TrafficRow,
)


@runtime_checkable
class CaptureEngine(Protocol):
    """フレームの取得元(agent 側)。AF_PACKET、将来は eBPF など。差し替え可能にするための境界。

    使い方: open() → recv() を繰り返す → close()。
    実装は `with` 文でも使えるようにしておくこと(__enter__ で open、__exit__ で close)。
    """

    def open(self) -> None:
        """キャプチャを開始する。失敗時は CaptureError(権限不足なら CapturePermissionError)。"""
        ...

    def close(self) -> None:
        """キャプチャを停止して資源を解放する。何度呼んでも安全であること。"""
        ...

    def recv(self, timeout: float | None = None) -> RawFrame | None:
        """1フレーム受信する。timeout 秒待っても来なければ None。None は「停止要求を確認する機会」。"""
        ...

    def stats(self) -> CaptureStats:
        """累積の統計(取りこぼし数を含む)。"""
        ...


@runtime_checkable
class FrameSource(Protocol):
    """フレームの入口(core 側)。analysis 以降は、これだけを知っていればよい。

    実装: IPC 経由で agent から受け取る IpcFrameSource、pcap ファイルを読む PcapFileSource(Step 5)。
    CaptureEngine(agent 側・フレーム単位)と違い、バッチ単位で受け取る。バッチには取りこぼしの
    累積カウンタが載っているので、「何個落としたか」を失わずに運べる。
    """

    def recv_batch(self, timeout: float | None = None) -> FrameBatch | None:
        """1バッチ受信する。timeout 秒待っても来なければ None。

        入力が尽きたら SourceExhausted(正常終了)、切断などの異常は IpcError など(異常終了)。
        """
        ...

    def stats(self) -> FrameSourceStats:
        """累積の統計(取りこぼしを含む)。"""
        ...

    def close(self) -> None:
        """資源を解放する。何度呼んでも安全であること。"""
        ...


@runtime_checkable
class FrameSink(Protocol):
    """フレームの出口(core 側)。パイプラインが、受け取ったバッチを順に渡していく先。

    実装: pcap ファイルに保存する PcapSink(Step 5)。Step 6 以降で、解析器なども同じ形で並ぶ。
    handle() が例外を出しても、パイプラインは他の sink を止めない(失敗は数えて隔離する)。
    """

    def handle(self, batch: FrameBatch) -> None:
        """1バッチを処理する。同じ sink の handle は、1つのスレッドから順番にしか呼ばれない。"""
        ...

    def close(self) -> None:
        """未処理を書き出して資源を解放する。何度呼んでも安全であること。"""
        ...


@runtime_checkable
class PacketConsumer(Protocol):
    """解析済みパケットの出口(Flow / Statistics / Detection …)。AnalysisSink から、バッチ単位で呼ばれる。

    frames と summaries は同じ長さ・同じ順序で、summaries[i] が frames[i] の要約。要約に収まらない情報
    (DNS の中身など、ペイロードが要るもの)が必要な消費者は、frames[i].data[s.payload_off:...] を読める。
    """

    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        ...

    def close(self) -> None:
        ...


@runtime_checkable
class FlowExporter(Protocol):
    """フローの記録の出口(DB への保存、統計、検知、ファイル出力 …)。FlowTable が、フローが終わるたびに呼ぶ。

    パケットの処理中に同期で呼ばれるので、重い処理(DB への書き込みなど)は、実装の中でバッファして別スレッドに任せること。
    例外を出しても FlowTable は止まらない(数えて、連続して失敗する exporter は外す)。
    """

    def on_flow(self, record: FlowRecord) -> None:
        ...

    def close(self) -> None:
        ...


@runtime_checkable
class Repository(Protocol):
    """保存先(core 側の境界)。実装: メモリ(テスト用)/ SQLite / PostgreSQL。

    * 書き込みは「1 回の呼び出し = 1 トランザクション」。途中までは入らない(全部入るか、StorageError)。
    * 同じフロー(run_id, flow_id, segment)を 2 回入れても 1 件のまま(再試行しても重複しない)。
    * 分の通信量は加算(同じ分を 2 回の起動が別々に数えても、合計になる)。
    * 失敗は StorageError。`retryable` が True なら、待てば直るかもしれない(接続断・ロック)。
    * どのメソッドも、複数のスレッドから呼んでよい(実装の中で直列化する)。
    """

    def migrate(self) -> list[int]:
        """スキーマを最新にする。新しく適用した version のリストを返す。"""
        ...

    def schema_version(self) -> int: ...

    def start_run(self, started_ns: int, iface: str = "", meta: dict | None = None) -> int: ...

    def end_run(self, run_id: int, ended_ns: int, reason: str) -> None: ...

    def close_stale_runs(self, now_ns: int) -> int:
        """終了が記録されていない run(異常終了)を "unclean" にする。数を返す。"""
        ...

    def runs(self, limit: int = 20) -> list[RunInfo]: ...

    def insert_flows(self, run_id: int, records: Sequence[FlowRecord]) -> int: ...

    def add_traffic(self, rows: Sequence[TrafficRow]) -> int: ...

    def insert_events(self, run_id: int, events: Sequence[HealthEvent]) -> int: ...

    def insert_alerts(self, run_id: int, alerts: Sequence[Alert]) -> int: ...

    def query_flows(self, query: FlowQuery) -> list[FlowRecord]: ...

    def query_traffic(self, since_s: int, until_s: int) -> list[TrafficPoint]: ...

    def query_events(self, since_ns: int = 0, limit: int = 100) -> list[HealthEvent]: ...

    def query_alerts(self, since_ns: int = 0, limit: int = 100, *, detector: str | None = None, min_severity: int = 0,
                     addr: str | None = None, kind: str | None = None, text: str | None = None) -> list[Alert]:
        """新しい順。addr は、src または dst の IP アドレス(文字列)。kind は完全一致。text は、message / subject に含まれる文字列
        (大文字小文字は区別しない。% や _ も、ただの文字として探す)。"""
        ...

    # ---- 誤検知の抑止(Step 22): 人が CLI で記録した、期限つきの規則 ----
    def add_suppression(self, rec: Suppression) -> int:
        """規則を 1 件入れる(rec.id は無視して採番)。有効な規則が MAX_SUPPRESSIONS 件を超えるときは ValueError。採番した id を返す。"""
        ...

    def query_suppressions(self, now_ns: int, *, active_only: bool = True, limit: int = 1000) -> list[Suppression]:
        """新しい順(id の降順)。active_only なら、期限内のものだけ。"""
        ...

    def end_suppression(self, suppression_id: int, now_ns: int) -> bool:
        """有効な規則を、いま終わらせる(期限を now_ns にする。記録は残す)。終わらせたら True、無い・すでに終わっていれば False。"""
        ...

    # ---- 履歴(Step 18): 「初めて」の記録と、ホストごとの 1 時間の要約 ----
    def upsert_seen(self, rows: Sequence[SeenRow]) -> int:
        """記録を入れる。すでにあれば first_ns は古い方、last_ns は新しい方を残す(再起動をまたいでも「初めて」が後ろに動かない)。"""
        ...

    def query_seen(self, limit: int) -> list[SeenRow]:
        """last_ns が新しい順に、最大 limit 件(起動時に、メモリの上限までを読み込む)。"""
        ...

    def query_new_seen(self, since_first_ns: int, limit: int, *, host: str | None = None, kind: str | None = None) -> list[SeenRow]:
        """first_ns >= since_first_ns(= その時刻以降に「初めて」見えたもの)を、初めて見えた時刻の新しい順に、最大 limit 件。
        host(内部ホストの IP)・kind(SEEN_KINDS のどれか)で絞れる。画面の「新しいホスト・接続先」用(読み取りだけ)。"""
        ...

    def upsert_host_hours(self, rows: Sequence[HostHourRow]) -> int:
        """1 時間の要約を入れる。すでにあれば、大きい方の値を残す(再起動で、その時間の途中から数え直しても値が減らない)。"""
        ...

    def query_host_hours(self, since_hour_s: int) -> list[HostHourRow]:
        """hour_s >= since_hour_s の全部(hour_s の昇順)。"""
        ...

    # ---- TLS クライアント(Step 20): (ホスト, JA4, SNI, 宛先)ごとの初回・最終・回数 ----
    def upsert_tls(self, rows: Sequence[TlsRow]) -> int:
        """記録を入れる。すでにあれば first_ns は古い方、last_ns は新しい方、count は大きい方を残す(メモリの値は、読み込んだ値から積み上がっているので、足さない)。"""
        ...

    def query_tls(self, limit: int, *, host: str | None = None, ja4: str | None = None, sni: str | None = None) -> list[TlsRow]:
        """last_ns が新しい順に、最大 limit 件。host / ja4 / sni(完全一致)で絞れる。起動時の読み込み(絞りなし)と、API の一覧の両方に使う。"""
        ...

    # ---- 対応(Step 14): 遮断の記録と監査 ----
    def insert_action(self, rec: ActionRecord) -> int:
        """対応を 1 件入れる(rec.id は無視して採番)。採番した id を返す。"""
        ...

    def get_action(self, action_id: int) -> ActionRecord | None: ...

    def query_actions(self, statuses: Sequence[str] | None = None, limit: int = 100, *, since_ns: int = 0,
                      addr: str | None = None) -> list[ActionRecord]:
        """新しい順(created_ns, id の降順)。statuses が None なら全部。"""
        ...

    def update_action(self, action_id: int, from_statuses: Sequence[str], status: str, now_ns: int, **fields: object) -> bool:
        """「いまの状態が from_statuses のどれか」のときだけ status に変える(compare-and-set)。変えたら True、条件が合わなければ False。
        fields に指定できるのは expires_ns / ttl_s / actor / error / reason だけ。遷移は ALLOWED_TRANSITIONS に従う(違反は ValueError)。"""
        ...

    def add_audit(self, entry: AuditEntry) -> int:
        """監査記録を追記する(採番した id を返す)。"""
        ...

    def query_audit(self, since_ns: int = 0, limit: int = 100, *, action_id: int | None = None) -> list[AuditEntry]:
        """新しい順。"""
        ...

    def purge_batch(self, kind: str, cutoff_ns: int, limit: int) -> int:
        """kind("flows" | "traffic" | "events" | "alerts" | "response" | "history" | "runs")の cutoff_ns より古いものを、最大 limit 件消す。消した数を返す。
        "response" は、監査記録と、終わった対応(TERMINAL_STATUSES)。まだ終わっていない対応は、古くても消さない。
        "history" は、「初めて」の記録(last_ns で判断)と、ホストごとの 1 時間の要約(その時間の終わりで判断)。
        "response" は、期限が cutoff_ns より前に切れた誤検知の抑止の規則も含む(監査記録と同じ保存期間)。"""
        ...

    def usage(self) -> StorageUsage:
        """使っている量とディスクの空き。容量の方針(storage.capacity)が使う。"""
        ...

    def reclaim_space(self) -> None:
        """消した分の場所を、できる範囲でディスクに返す(返せない DB では何もしない)。"""
        ...

    def backup(self, destination: str | os.PathLike[str]) -> None:
        """動いたまま、一貫した写しを作る。対応していない DB は StorageError。"""
        ...

    def compact(self) -> None:
        """ファイルを作り直して小さくする(ほかの利用者がいないときに)。対応していない DB は StorageError。"""
        ...

    def counts(self) -> StorageCounts: ...

    def close(self) -> None: ...
