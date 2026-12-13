"""IPC テストの共通フィクスチャ。agent(サーバ)をプロセス内のスレッドで動かし、偽エンジンを注入する。"""

from __future__ import annotations

import os
import shutil
import tempfile
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fake_engine import FakeEngine

from netsentinel.core.interfaces import CaptureEngine
from netsentinel.core.models import FrameBatch, InterfaceInfo, LinkType, OperState
from netsentinel.ipc.client import IpcFrameSource
from netsentinel.ipc.server import AgentConfig, AgentServer


def fake_interfaces() -> list[InterfaceInfo]:
    def info(name: str, index: int) -> InterfaceInfo:
        return InterfaceInfo(name=name, index=index, admin_up=True, operstate=OperState.UP, mtu=1500,
                             mac="02:00:00:00:00:01", is_loopback=False, is_virtual=False,
                             link_type=LinkType.ETHERNET)
    return [info("fake0", 1), info("other0", 2)]


@dataclass
class Env:
    server: AgentServer
    source: IpcFrameSource | None
    run_dir: Path
    config: AgentConfig
    engines: list[FakeEngine] = field(default_factory=list)  # start のたびに、先頭から順に使われる
    requests: list[tuple[str, int, str | None]] = field(default_factory=list)
    used: int = 0  # これまでに使ったエンジンの数


@pytest.fixture
def run_dir() -> Iterator[Path]:
    # AF_UNIX のパスは 107 文字までなので、pytest の tmp_path ではなく短いディレクトリを使う
    path = Path(tempfile.mkdtemp(prefix="nsipc-"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def make_env(run_dir: Path) -> Iterator[Callable[..., Env]]:
    envs: list[Env] = []

    def make(
        engine_factory: Callable[[str, int, str | None], CaptureEngine] | None = None,
        *,
        engines: list[FakeEngine] | None = None,
        connect: bool = True,
        **overrides: Any,
    ) -> Env:
        """engines を渡すと、start のたびに先頭から1つずつ使う。engine_factory を渡すとそちらが優先。"""
        defaults: dict[str, Any] = dict(
            run_dir=run_dir, allowed_interfaces=frozenset({"fake0"}), allowed_uids=frozenset({os.geteuid()}),
            poll_interval_s=0.02, data_wait_s=0.5, batch_max_delay_s=0.002,
        )
        agent_uids = overrides.pop("agent_uids", None)
        resolver = overrides.pop("iface_resolver", lambda i: f"ifx{i}")
        lister = overrides.pop("interface_lister", fake_interfaces)
        config = AgentConfig(**{**defaults, **overrides})
        env = Env(server=None, source=None, run_dir=run_dir, config=config,  # type: ignore[arg-type]
                  engines=list(engines or []))

        def default_factory(iface: str, snaplen: int, bpf_filter: str | None) -> CaptureEngine:
            env.requests.append((iface, snaplen, bpf_filter))
            if engine_factory is not None:
                return engine_factory(iface, snaplen, bpf_filter)
            if env.used >= len(env.engines):
                env.engines.append(FakeEngine())
            env.used += 1
            return env.engines[env.used - 1]

        env.server = AgentServer(config, engine_factory=default_factory, interface_lister=lister)
        env.server.start()
        envs.append(env)
        if connect:
            env.source = IpcFrameSource(run_dir, timeout=3.0, iface_resolver=resolver, agent_uids=agent_uids)
            env.source.connect()
        return env

    yield make
    for env in envs:
        if env.source is not None:
            env.source.close()
        env.server.close()


class Collector:
    """バックグラウンドで data を読み続け、届いたバッチを溜める(core の消費者の代わり)。"""

    def __init__(self, source: IpcFrameSource) -> None:
        self.batches: list[FrameBatch] = []
        self._source = source
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self.error: Exception | None = None

    def start(self) -> Collector:
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                batch = self._source.recv_batch(timeout=0.02)
            except Exception as exc:  # noqa: BLE001
                self.error = exc
                return
            if batch is not None:
                self.batches.append(batch)

    def stop(self) -> list[FrameBatch]:
        self._stop.set()
        self._thread.join(5)
        return self.batches

    @property
    def frames(self) -> list:
        return [f for b in self.batches for f in b.frames]


def wait_for(predicate: Callable[[], bool], timeout: float = 5.0, interval: float = 0.01) -> bool:
    import time
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()
