"""`netsentinel run`: 常駐サービスの本体(Composition Root)。

    agent ──IPC──▶ ReconnectingFrameSource ─▶ Pipeline ─▶ AnalysisSink ─▶ [FlowTable][TrafficStats][DnsStats]
                                                                              │ フローが終わるたび   │ 1 分ごと         │ 健全性の変化
                                                                              ▼                    ▼                  ▼
                                                                         StorageWriter(別スレッド・上限つきキュー)──▶ Repository(SQLite / PostgreSQL)
                                                                         Purger(別スレッド)が、保存期間を過ぎたものを少しずつ削除

メインスレッドは 1 秒ごと(tick_interval_s)に、時計を進め、健全性を判定し、通信量の確定分を保存に回し、systemd に生存を伝える。

方針
  * **監視を止めない**: DB が落ちていても・遅くても、取り込みと画面用の統計は動き続ける(保存だけが溜まり、溢れた分は数えて健全性に出す)。
  * **agent が落ちても止めない**: 再接続し続ける(給電が戻れば自動で再開)。ただし設定の誤り(許可されていない IF など)は、待っても直らないので終了する。
  * **直らない設定の誤りは、起動時に終了する**: 未知の設定キー・新しすぎる DB スキーマ・DSN の権限不備など(黙って動き続けない)。
  * 停止(SIGTERM / SIGINT)では、残りのフローと分の通信量を保存してから、run の終了を記録する。
"""

from __future__ import annotations

import dataclasses
import logging
import os
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from netsentinel.api import ApiContext, ApiServer, SnapshotHub
from netsentinel.bpf import FrameFilter
from netsentinel.config.loader import read_api_token
from netsentinel.config.schema import AppConfig
from netsentinel.core.errors import ConfigError, StorageError
from netsentinel.core.interfaces import Repository
from netsentinel.core.models import Alert, Direction, FlowRecord, HealthLevel, RawFrame
from netsentinel.ipc.client import IpcFrameSource
from netsentinel.ipc.reconnect import ReconnectingFrameSource, ReconnectPolicy
from netsentinel.pcap import PcapFileSource
from netsentinel.pipeline import Pipeline
from netsentinel.service.events import HealthEventRecorder
from netsentinel.service.localnets import LocalPrefixWatcher
from netsentinel.service.monitor import Monitor, MonitorView
from netsentinel.service.procstats import ProcessSampler
from netsentinel.service.snapshot import view_to_dict
from netsentinel.service.systemd import Notifier
from netsentinel.storage import CapacityPolicy, MemoryRepository, PostgresConnector, SqlRepository, SqliteConnector
from netsentinel.response.client import ResponderClient
from netsentinel.response.manager import ResponseManager
from netsentinel.service.analysis import build_analysis
from netsentinel.service.suppress_sync import SuppressionSync
from netsentinel.storage.retention import Purger, RetentionPolicy
from netsentinel.storage.traffic import TrafficPersister
from netsentinel.storage.writer import StorageWriter

log = logging.getLogger("netsentinel.service")

# Python はスレッドを「この時間ごと」にしか切り替えない(既定 5 ms)。解析スレッドが CPU を使い切っていると、
# 1 回の API 応答(数十回の切り替えが要る)に 0.3〜0.9 秒かかった(Step 12 の負荷試験)。1 ms にすると約 0.06 秒に縮み、
# 取り込みの速さは変わらなかった(27.2k → 27.2k フレーム/秒)。docs/performance.md
SWITCH_INTERVAL_S = 0.001
HISTORY_FLUSH_S = 60.0  # 履歴(「初めて」の記録・1 時間の要約)を保存に回す間隔(秒)


def _version() -> str:
    try:
        from importlib.metadata import version  # noqa: PLC0415

        return version("netsentinel")
    except Exception:  # noqa: BLE001 - 未インストール(ソースから直接実行)
        return "dev"


def build_repository(cfg: AppConfig, env: Mapping[str, str]) -> Repository | None:
    """設定から Repository を作る(まだ接続しない)。backend = none なら None。"""
    st = cfg.storage
    if st.backend == "none":
        return None
    if st.backend == "memory":
        return MemoryRepository()
    if st.backend == "sqlite":
        return SqlRepository(SqliteConnector(st.path, max_bytes=st.retention.max_size_mb << 20))
    from netsentinel.config.loader import read_secret_dsn  # noqa: PLC0415

    return SqlRepository(PostgresConnector(read_secret_dsn(st.dsn_env, st.dsn_file, env)))


def loopback_ifindexes(names: set[str]) -> frozenset[int]:
    out = set()
    for name in names:
        try:
            out.add(socket.if_nametoindex(name))
        except OSError as exc:
            raise ConfigError(f"[agent] loopback_interfaces: インターフェース {name!r} が見つかりません") from exc
    return frozenset(out)


class _KeepOpen:
    """FlowTable に渡す exporter の包み。FlowTable.close が呼ぶ close では、書き込みスレッドを閉じない
    (そのあと、分の通信量・イベントも書く必要がある。閉じる順序は Service が管理する)。"""

    def __init__(self, writer: StorageWriter) -> None:
        self._writer = writer
        self.exporter_name = "StorageWriter"

    def on_flow(self, record: FlowRecord) -> None:
        self._writer.on_flow(record)

    def close(self) -> None:
        pass


class Service:
    def __init__(
        self,
        cfg: AppConfig,
        *,
        env: Mapping[str, str] | None = None,
        repo: Repository | None = None,
        pcap: Path | None = None,
        speed: float | None = None,
        duration: float | None = None,
        notifier: Notifier | None = None,
        install_signals: bool = True,
        clock_ns: Callable[[], int] = time.time_ns,
        euid: Callable[[], int] | None = None,
        response_facts: Callable[[], Any] | None = None,
    ) -> None:
        if speed is not None and pcap is None:
            raise ValueError("speed は pcap と一緒に使います")
        if duration is not None and duration <= 0:
            raise ValueError("duration は正の数にしてください")
        self.cfg = cfg
        self._agent_uids: frozenset[int] | None = None  # run() で [agent] uids / users から決める
        self._response_facts = response_facts  # テスト用: この機器のアドレスなどの読み取りを差し替える
        self._env = os.environ if env is None else env
        self._repo_override = repo
        self._pcap, self._speed, self._duration = pcap, speed, duration
        self._notifier = notifier or Notifier(cfg.service.notify_systemd, self._env)
        self._install_signals = install_signals
        self._clock_ns = clock_ns
        self._euid = euid if euid is not None else (lambda: os.geteuid())  # 呼び出しのときに評価する(差し替えられるように)
        self.api: ApiServer | None = None
        self.hub: SnapshotHub | None = None
        self._token: str | None = None
        self._stop = threading.Event()
        self.pipeline: Pipeline | None = None
        self.monitor: Monitor | None = None
        self._localnets: LocalPrefixWatcher | None = None
        self.writer: StorageWriter | None = None
        self.purger: Purger | None = None
        self._lost = 0  # 終了時点で、保存できずに失われた記録の数
        self.suppress_sync: SuppressionSync | None = None
        self._history_next = 0.0  # 次に、履歴(「初めて」の記録・1 時間の要約)を保存に回す時刻(monotonic)
        self.recorder: HealthEventRecorder | None = None
        self.response: ResponseManager | None = None
        self.repo: Repository | None = None
        self.source: Any = None
        self.exit_reason = ""
        self.started = threading.Event()  # 取り込みの準備ができた(テスト・他のスレッドが待てる)
        self._agent_state = ""  # 画面・systemd に出す、agent との接続の状態(pcap の再生では空のまま)
        self._waiting_for_agent = False  # 起動時に agent が居なかった(最初の接続で「取り込みを開始しました」を出す)
        self._sampler = ProcessSampler()  # /status と公開に載せる、自プロセスの資源使用量

    # ------------------------------------------------------------ 外から
    def request_stop(self) -> None:
        """停止を要求する(どのスレッドからでも・シグナルハンドラからも呼べる)。"""
        self._stop.set()

    # ------------------------------------------------------------ 組み立て
    def _source_name(self) -> str:
        return self._pcap.name if self._pcap else self.cfg.agent.iface

    def _open_storage(self, run_meta: dict[str, Any]) -> StorageWriter | None:
        cfg = self.cfg
        repo = self._repo_override if self._repo_override is not None else build_repository(cfg, self._env)
        if repo is None:
            return None
        self.repo = repo
        st = cfg.storage
        iface = self._source_name()

        def prepare() -> int:
            repo.migrate()
            stale = repo.close_stale_runs(self._clock_ns())
            if stale:
                log.warning("前回の起動が正常に終了していません(%d 件を unclean として記録しました)", stale)
            return repo.start_run(self._clock_ns(), iface, run_meta)

        try:
            run_id: int | None = prepare()
        except StorageError as exc:
            if not exc.retryable:
                if self._repo_override is None:
                    repo.close()
                raise  # スキーマが新しすぎる・権限不備など: 待っても直らないので、起動しない
            log.warning("DB にまだ接続できません。取り込みは始め、保存は接続できしだい始めます: %s", exc)
            run_id = None
        return StorageWriter(repo, run_id, prepare=prepare, flush_interval_s=st.flush_interval_s, batch_size=st.batch_size, queue_max=st.queue_max,
                             overflow="block" if self._pcap is not None else "drop")

    def _load_history(self) -> tuple[list[Any], list[Any]] | None:
        """前の起動までの「初めて」の記録と 1 時間の要約を DB から読む(再起動をまたいで、学習を続けるため)。読めなければ、空から始める。"""
        d = self.cfg.detect
        if self.repo is None or not d.enabled or not d.history.enabled or not self.cfg.storage.store_history:
            return None
        try:
            window_s = d.baseline.window_hours * 3600
            since_hour = self._clock_ns() // 1_000_000_000 // 3600 * 3600 - window_s
            seen = self.repo.query_seen(d.history.max_entries)
            hours = self.repo.query_host_hours(since_hour)
        except StorageError as exc:
            log.warning("履歴(「初めて」の記録)を DB から読めませんでした。空から始めます(学習をやり直します): %s", exc)
            return None
        log.info("履歴を読み込みました: 「初めて」の記録 %d 件 / 1 時間の要約 %d 件", len(seen), len(hours))
        return seen, hours

    def _load_tls(self) -> list[Any] | None:
        """前の起動までの TLS クライアントの記録(JA4・SNI・宛先)を DB から読む。履歴と同じ設定([storage] store_history)に従う。"""
        d = self.cfg.detect
        if self.repo is None or not d.enabled or not d.history.enabled or not d.tls.enabled or not self.cfg.storage.store_history:
            return None
        try:
            rows = self.repo.query_tls(d.tls.max_entries)
        except StorageError as exc:
            log.warning("TLS クライアントの記録を DB から読めませんでした。空から始めます: %s", exc)
            return None
        log.info("TLS クライアントの記録を読み込みました: %d 件", len(rows))
        return rows

    def _flush_history(self, monitor: Monitor, *, final: bool = False) -> None:
        """未保存の履歴を、書き込み層に渡す(解析と同じ排他のもとで取り出すだけ。DB には書かない)。"""
        w = self.writer
        if w is None or monitor.detect is None or not self.cfg.storage.store_history:
            return
        now = time.monotonic()
        if not final and now < self._history_next:
            return
        self._history_next = now + HISTORY_FLUSH_S
        while True:
            with monitor.locked():
                seen, hours = monitor.detect.take_history(5000)
            for r in seen:
                w.add_seen(r)
            for h in hours:
                w.add_hour(h)
            with monitor.locked():
                tls = monitor.detect.take_tls(5000)
            for t in tls:
                w.add_tls(t)
            if (len(seen) < 5000 and len(tls) < 5000) or not final:  # 終了時だけは、残りを全部出す(通常の周期では、次の周期に回す)
                break

    def _facts_kw(self) -> dict[str, Any]:
        return {"facts": self._response_facts} if self._response_facts is not None else {}

    def _make_response(self, replay: bool) -> ResponseManager | None:
        """対応マネージャ(Step 14)。off なら作らない。pcap の再生では、実機に触れないよう dry_run に固定し、記録はメモリだけに置く。"""
        rc = self.cfg.response
        if rc.mode == "off":
            return None
        if replay:
            repo = MemoryRepository()
            repo.migrate()
            return ResponseManager(rc, repo, None, mode="dry_run", clock_ns=self._clock_ns, **self._facts_kw())
        repo = self.repo
        if repo is None:  # 保存先なし: dry_run だけ(設定の検査で、approve / auto は弾かれている)。記録はメモリに置く
            repo = MemoryRepository()
            repo.migrate()
        client = ResponderClient(rc.socket) if rc.mode in ("approve", "auto") else None
        return ResponseManager(rc, repo, client, clock_ns=self._clock_ns, **self._facts_kw())

    def _make_source(self, loopback_names: set[str]) -> tuple[Any, Callable[[], Any] | None]:
        a = self.cfg.agent
        if self._pcap is not None:
            bpf = FrameFilter(a.bpf_filter) if a.bpf_filter else None

            def keep(frame: RawFrame) -> bool:
                if frame.direction == Direction.IN and frame.iface in loopback_names:
                    return False
                return bpf is None or bpf(frame)

            return PcapFileSource(self._pcap, speed=self._speed, frame_filter=keep), None
        uids = self._agent_uids
        policy = ReconnectPolicy(a.reconnect_initial_s, a.reconnect_max_s, a.reconnect_factor, a.give_up_after_s)
        src = ReconnectingFrameSource(lambda: IpcFrameSource(a.run_dir, agent_uids=uids), a.iface, snaplen=a.snaplen, bpf_filter=a.bpf_filter,
                                      policy=policy, listener=self._on_source_event)
        src.connect()  # つながらなくても例外にはしない(agent より先に起動してよい)。設定の誤り(AgentError)だけは、ここで終了する
        return src, src.stop

    def _announce_capture(self) -> None:
        log.info("取り込みを開始しました: source=%s storage=%s", self._source_name(), self.cfg.storage.backend)

    def _on_source_event(self, event: str, fields: dict) -> None:
        self._agent_state = {"connected": "agent に接続中", "reconnected": "agent に再接続しました", "disconnected": "agent との接続が切れています(再接続中)"}.get(event, event)
        if event == "connected" and self._waiting_for_agent:  # 起動後に、初めてつながった
            self._waiting_for_agent = False
            self._announce_capture()
            self._notifier.status(f"監視中: {self._source_name()}")
        elif event in ("disconnected", "reconnected"):  # 周期のログを待たずに、systemctl status に反映する
            self._notifier.status(f"{self._agent_state}: {self._source_name()}")

    # ------------------------------------------------------------ 本体
    def run(self) -> int:
        cfg = self.cfg
        if self._pcap is None and not cfg.agent.iface:
            raise ConfigError("[agent] iface(監視するインターフェース名)が必要です。--pcap で pcap を取り込むこともできます")
        if self._pcap is not None and not self._pcap.is_file():
            raise ConfigError(f"pcap が見つかりません: {self._pcap}")
        if cfg.api.enabled:  # 起動前に検査する(DB に run を作ってから失敗する、ということがないように)
            if self._euid() == 0:
                raise ConfigError("[api] API は root では動かせません(攻撃者が作れる入力を扱うため)。専用ユーザーで netsentinel run を動かしてください")
            self._token = read_api_token(cfg.api.token_env, cfg.api.token_file, self._env)
        replay = self._pcap is not None
        if not replay:  # 無いユーザー名は、DB に run を作る前に設定の誤りとして止める
            try:
                self._agent_uids = cfg.agent.trusted_uids()
            except ValueError as exc:
                raise ConfigError(f"[agent] users: {exc}") from exc
        loopback_names = set(cfg.agent.loopback_interfaces)
        if not replay and cfg.agent.iface == "lo":
            loopback_names.add("lo")
        loopback = loopback_ifindexes(loopback_names) if not replay else frozenset()

        meta = {"pid": os.getpid(), "host": socket.gethostname(), "mode": "pcap" if replay else "live"}
        writer = self._open_storage(meta)
        self.writer = writer
        st = cfg.storage
        exporters = [_KeepOpen(writer)] if writer is not None and st.store_flows else []
        def probe() -> tuple[bool, bool, int]:
            s = writer.stats() if writer is not None else None
            return (s.down, True, s.lost) if s is not None else (False, False, 0)

        def capacity_probe() -> tuple[int | None, bool]:
            c = self.purger.capacity_status if self.purger is not None else None
            if c is None:
                return None, False
            return ((c.free_disk_bytes or 0) >> 20 if c.low_disk else None), c.over_limit

        response = self.response = self._make_response(replay)
        on_alert: list[Callable[[Alert], None]] = []
        if writer is not None and st.store_alerts:
            on_alert.append(writer.add_alert)
        if response is not None:
            on_alert.append(response.on_alert)
        monitor = Monitor(
            self._source_name(), loopback_ifindexes=loopback, wall_clock=not replay, top=5,
            stats_config=dataclasses.replace(cfg.stats, loopback_ifindexes=loopback),
            flow_config=dataclasses.replace(cfg.flow, loopback_ifindexes=loopback), health_config=cfg.health,
            clock=self._clock_ns, flow_exporters=exporters, storage_probe=probe if writer is not None else None,
            capacity_probe=capacity_probe if writer is not None else None,
            detect_config=cfg.detect, on_alert=on_alert,
            extra_disabled=response.health_disabled if response is not None else None, history_rows=self._load_history(), tls_rows=self._load_tls())
        self.monitor = monitor
        if not replay and monitor.detect is not None:  # この LAN のグローバル IPv6 を「内部」に足す(取り込みを始める前に)
            self._localnets = LocalPrefixWatcher(cfg.agent.iface, cfg.detect.home_ipv6, cfg.detect.home_nets, monitor.set_local_networks)
            self._localnets.refresh(time.monotonic())
        recorder = HealthEventRecorder(writer.add_event) if writer is not None and st.store_events else None
        self.recorder = recorder
        persister = TrafficPersister(monitor.traffic, writer.add_traffic, st.traffic_grace_s) if writer is not None and st.store_traffic else None
        if self.repo is not None:
            r = st.retention
            capacity = CapacityPolicy(r.max_size_mb << 20, r.min_free_mb << 20)
            # 再生では、記録の時刻が過去なので、保存期間では消さない(容量の上限だけは守る。書けずに待つ時間が短いよう、間隔も短く)
            days = (0,) * 6 if replay else (r.flows_days, r.traffic_days, r.events_days, r.alerts_days, r.response_days, r.history_days)
            every_s = 1.0 if replay else 30.0
            self.purger = Purger(self.repo, RetentionPolicy(*days), interval_s=st.purge_interval_s, batch=st.purge_batch,
                                 clock_ns=self._clock_ns, capacity=capacity, first_delay_s=every_s, capacity_interval_s=every_s)
        if self.repo is not None and not replay and monitor.detect is not None:
            self.suppress_sync = SuppressionSync(self.repo, monitor.detect.set_suppressions, clock_ns=self._clock_ns)  # 誤検知の規則(CLI で記録)を反映

        source: Any = None
        error: list[BaseException] = []
        done = threading.Event()
        prev: dict[int, Any] = {}
        thread: threading.Thread | None = None
        end_reason = "error"
        previous_switch_interval = sys.getswitchinterval()
        sys.setswitchinterval(SWITCH_INTERVAL_S)  # 解析スレッドが全力で走っていても、API などの応答が遅れすぎないように(下の説明)
        try:
            self._start_api(monitor, writer)
            source, stopper = self._make_source(loopback_names)
            self.source = source
            pipeline = Pipeline(source, [monitor.make_sink()], queue_bytes=cfg.service.queue_mb * 1024 * 1024, overflow="block" if replay else "drop", stopper=stopper)
            self.pipeline = pipeline
            monitor.pipeline = pipeline

            def worker() -> None:
                try:
                    pipeline.run()
                except BaseException as exc:  # noqa: BLE001 - メインスレッドで報告する
                    error.append(exc)
                finally:
                    done.set()

            if self._install_signals:
                for sig in (signal.SIGINT, signal.SIGTERM):
                    try:
                        prev[sig] = signal.signal(sig, lambda _s, _f: self.request_stop())
                    except ValueError:  # メインスレッド以外では設定できない
                        break
            # agent につながる前に「取り込みを開始した」とは言わない。ここより後の接続は、_on_source_event が知らせる
            # (再接続を試すのは、下で起動する取り込みのスレッドだけなので、判定と起動の間につながることはない)
            self._waiting_for_agent = not replay and not source.connected
            if self._waiting_for_agent:
                self._agent_state = "agent の接続待ち"
                log.info("agent の接続待ちです。接続できしだい取り込みを始めます: source=%s storage=%s", self._source_name(), st.backend)
            waiting = self._waiting_for_agent
            self._publish(monitor.view(), writer)  # (最初のスナップショットも、これで出る: 起動直後の API が 503 にならない)
            # ↑ 健全性の基準(増分の起点)を、取り込みの開始前に取る。最初の 1 tick の間の出来事も、増分として見える
            thread = threading.Thread(target=worker, name="netsentinel-pipeline", daemon=True)
            # READY は agent が居なくても送る(core は agent より先に起動してよい。送らないと Type=notify のユニットが起動失敗になる)
            self._notifier.ready(f"{'agent の接続待ち' if waiting else '監視中'}: {self._source_name()}")
            thread.start()
            if not waiting:
                self._announce_capture()
            self.started.set()
            self._main_loop(monitor, pipeline, done, recorder, persister, writer)
            end_reason = pipeline.stats().end_reason or "stopped"
        finally:
            try:
                for sig, handler in prev.items():
                    signal.signal(sig, handler)
                self._notifier.stopping()
                if self.pipeline is not None and thread is not None:
                    self.pipeline.stop()
                    thread.join(timeout=cfg.service.shutdown_timeout_s)
                self._shutdown(monitor, recorder, persister, writer, end_reason)
                if source is not None:
                    source.close()
            finally:
                sys.setswitchinterval(previous_switch_interval)  # 終了処理(DB への最後の書き込み)も 1 ms のまま行い、最後に戻す
        exc = error[0] if error else None
        if exc is not None:
            raise exc
        self.exit_reason = end_reason
        # pcap の再生は「このファイルを解析して保存する」操作なので、保存できなかった記録があれば失敗として返す
        return 1 if self._pcap is not None and self._lost else 0

    # ------------------------------------------------------------ API
    def _service_info(self, writer: StorageWriter | None) -> dict[str, Any]:
        ws = writer.stats() if writer is not None else None
        storage: dict[str, Any] = {"backend": self.cfg.storage.backend, "enabled": ws is not None}
        if ws is not None:
            storage |= {"down": ws.down, "queued": ws.queued, "lost": ws.lost, "written_flows": ws.written_flows, "run_id": writer.run_id if writer else None}
        purger = self.purger
        if purger is not None and (c := purger.capacity_status) is not None:
            storage |= {"used_bytes": c.used_bytes, "allocated_bytes": c.allocated_bytes, "max_bytes": c.max_bytes,
                        "free_disk_bytes": c.free_disk_bytes, "trimmed": purger.capacity_deleted}
        info: dict[str, Any] = {"mode": "pcap" if self._pcap is not None else "live", "agent": self._agent_state, "storage": storage,
                                "process": self._sampler.sample()}
        if self.response is not None:
            info["response"] = self.response.status(max_age_s=2.0)
        return info

    def _start_api(self, monitor: Monitor, writer: StorageWriter | None) -> None:
        if self._token is None:
            return
        started = time.monotonic()
        hub = self.hub = SnapshotHub()

        def status() -> dict[str, Any]:
            return {"version": _version(), "source": self._source_name(), "uptime_s": round(time.monotonic() - started, 1),
                    **self._service_info(writer)}

        def active(n: int, by: str) -> list[FlowRecord]:
            with monitor.locked():
                return monitor.flow.top(n, by)

        def recent_alerts(n: int) -> list[Alert]:
            return monitor.detect.recent(n) if monitor.detect is not None else []

        def recent_tls(n: int, host: str | None, ja4: str | None, sni: str | None) -> list[Any]:
            if monitor.detect is None:
                return []
            with monitor.locked():
                return monitor.detect.tls_rows(n, host, ja4, sni)

        ctx = ApiContext(hub=hub, repo=self.repo, active_flows=active, status=status, clock_ns=self._clock_ns,
                         recent_alerts=recent_alerts, recent_tls=recent_tls, detect_enabled=monitor.detect is not None,
                         analysis=build_analysis(self.cfg.detect, monitor.detect.home if monitor.detect is not None else None),
                         response_repo=self.response.repo if self.response is not None else None)
        api = ApiServer(self.cfg.api, ctx, self._token)
        api.start()  # bind できなければ ApiError(取り込みを始める前に失敗する)
        self.api = api

    def _publish(self, view: MonitorView, writer: StorageWriter | None) -> None:
        if self.hub is not None:
            extra = self._service_info(writer)  # いまの値を取っておく(変換は、読む人が来たときに行われる)
            self.hub.publish(lambda: {**view_to_dict(view), "service": extra})

    def _main_loop(self, monitor: Monitor, pipeline: Pipeline, done: threading.Event, recorder: HealthEventRecorder | None,
                   persister: TrafficPersister | None, writer: StorageWriter | None) -> None:
        sv = self.cfg.service
        stats_every = self.cfg.logging.stats_interval_s
        deadline = time.monotonic() + self._duration if self._duration else None
        next_log = time.monotonic() + stats_every if stats_every > 0 else None
        stopping = False
        next_tick = time.monotonic() + sv.tick_interval_s
        while True:
            # 短い刻みで待つ: tick_interval_s が長くても、停止要求・取り込みの終了にすぐ反応する
            if done.wait(max(0.0, min(0.1, next_tick - time.monotonic()))):
                break
            now = time.monotonic()
            if not stopping and (self._stop.is_set() or (deadline is not None and now >= deadline)):
                stopping = True
                log.info("停止します")
                pipeline.stop()
            if now < next_tick:
                continue
            next_tick = now + sv.tick_interval_s
            try:
                view = monitor.view()
                self._publish(view, writer)
                self._housekeeping(monitor, view, recorder, persister)
                self._notifier.watchdog()
                if next_log is not None and time.monotonic() >= next_log:
                    next_log += stats_every
                    self._log_stats(view, writer)
            except Exception:  # noqa: BLE001 - 周期処理の失敗で、取り込みを止めない
                log.exception("周期処理で想定外のエラー(取り込みは続けます)")
        # 取り込みが終わった(停止・入力が尽きた・取り込みの異常終了)

    def _housekeeping(self, monitor: Monitor, view: MonitorView, recorder: HealthEventRecorder | None, persister: TrafficPersister | None) -> None:
        if recorder is not None:
            recorder.update(view.health, view.stats.now_ns if not monitor.wall_clock else self._clock_ns())
        if persister is not None:
            with monitor.locked():
                persister.tick(view.stats.now_ns)
        self._flush_history(monitor)
        if self._localnets is not None:  # ISP がプレフィックスを変えることがある
            self._localnets.refresh(time.monotonic())

    def _log_stats(self, view: MonitorView, writer: StorageWriter | None) -> None:
        t = view.stats.totals
        ws = writer.stats() if writer is not None else None
        ds = view.detect
        msg = (f"稼働中: パケット {t.packets} / フロー {view.flow_stats.flows_active} / 取りこぼし {view.health.total_drops} / "
               f"健全性 {view.health.level.name}" + (f" / DB 書込 {ws.written_flows} フロー・待ち {ws.queued}・失った {ws.lost}" if ws else "")
               + (f" / アラート {ds.alerts}" if ds is not None else ""))
        fields = {"packets": t.packets, "flows_active": view.flow_stats.flows_active, "drops": view.health.total_drops, "health": view.health.level.name}
        if ds is not None:
            fields |= {"alerts": ds.alerts, "detect_errors": ds.errors}
        if ws is not None:
            fields |= {"db_written_flows": ws.written_flows, "db_queued": ws.queued, "db_lost": ws.lost, "db_down": ws.down}
        log.info(msg, extra={"fields": fields})
        self._notifier.status(f"{self._agent_state or '監視中'}: パケット {t.packets}, 健全性 {view.health.level.name}")
        if view.health.level >= HealthLevel.WARN:
            for issue in view.health.issues:
                log.warning("健全性 %s: %s(%s)", issue.level.name, issue.message, issue.code)

    def _shutdown(self, monitor: Monitor | None, recorder: HealthEventRecorder | None, persister: TrafficPersister | None,
                  writer: StorageWriter | None, end_reason: str) -> None:
        """残りを保存して、きれいに閉じる(各段が失敗しても、あとの段は実行する)。"""
        def step(name: str, fn: Callable[[], Any]) -> None:
            try:
                fn()
            except Exception:  # noqa: BLE001
                log.exception("停止処理の「%s」に失敗しました", name)

        if self.api is not None:
            step("API の停止", self.api.close)  # 最初に止める(クライアントには 1001 で知らせる。以降の後始末と競合しない)
        if self.hub is not None:
            self.hub.close()
        if self.response is not None:  # 遮断は responder(カーネル)に残る。期限が来れば、そちらで解除される
            step("対応マネージャの停止", self.response.close)
        if monitor is not None:
            def last_view() -> None:
                view = monitor.view(finished=True)
                if recorder is not None:
                    recorder.update(view.health, self._clock_ns())

            step("最後の判定", last_view)
            step("フロー表を閉じる", monitor.finish)  # 残りのフローが SHUTDOWN として writer に渡る
            if persister is not None:
                def finish_traffic() -> None:
                    with monitor.locked():
                        persister.finish()

                step("通信量の確定", finish_traffic)
        if monitor is not None:
            step("履歴の確定", lambda: self._flush_history(monitor, final=True))
        if self.suppress_sync is not None:
            step("誤検知の規則の反映の停止", self.suppress_sync.close)
        # pcap の再生は、書き切る間も容量の上限を調べ続ける(上限いっぱいで止まった書き込みを、削除で進める)
        if self.purger is not None and self._pcap is None:
            step("削除スレッドの停止", self.purger.close)
        if writer is not None:
            step("保存の書き切り", lambda: writer.close(self.cfg.service.shutdown_timeout_s))
            self._lost = lost = writer.stats().lost
            if lost:
                log.error("保存されずに失われた記録が %d 件あります", lost)
        if self.purger is not None and self._pcap is not None:
            step("削除スレッドの停止", self.purger.close)
        if self.repo is not None:
            run_id = writer.run_id if writer is not None else None
            if run_id is not None:
                step("run の終了を記録", lambda: self.repo.end_run(run_id, self._clock_ns(), end_reason))  # type: ignore[union-attr]
            if self._repo_override is None:  # 外から渡された Repository は、渡した側が閉じる
                step("DB を閉じる", self.repo.close)
        log.info("終了しました(理由: %s)", end_reason)
