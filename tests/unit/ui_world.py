"""UI の E2E 用の「世界」: 実際の Service で pcap を取り込み(本物のパーサ・フロー表・統計・SQLite)、その結果から
API(本物の ApiServer + UI)を立てる。pcap は、現在時刻の直前の 10 分間(履歴の既定の期間に入る)。敵対的な DNS 名を含む。"""

from __future__ import annotations

import copy
import math
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import analysis_builders as ab
import dns_builders as dnsb
from api_helpers import Api
from test_live import frame
from test_service import read_db, sqlite_cfg

from netsentinel.detect import DetectConfig
from netsentinel.service.analysis import build_analysis
from netsentinel.api import ApiContext, SnapshotHub
from netsentinel.core.models import Direction
from netsentinel.pcap import PcapNgWriter
from netsentinel.service import Service
from netsentinel.service.snapshot import view_to_dict

# パケットの中の DNS 名(UI が文字列として扱うべき、ありとあらゆる悪意)。ラベルは latin-1 の 1 バイトずつ。
HOSTILE = [
    "<img src=x onerror=window.__pwned=1>.evil.test",
    "\"><script>window.__pwned=2</script>.x.test",
    "'-alert(3)-'.js.test",
    "\x1b[31mred\x1b[0m.ansi.test",
    "rlo‮txt.exe.test".encode("utf-8").decode("latin-1"),
    "a\nb\tc.ctl.test",
]


def build_pcap(path: Path, now: float) -> None:
    t0 = now - 600
    frames = []
    for sec in range(560):
        if 180 <= sec < 300:  # 2 分間、何も見えなかった(取り込みが止まっていた)ことにする → 履歴の線が途切れる
            continue
        n = 3 + round(6 * (1 + math.sin(sec / 40)))
        for i in range(n):
            sport = 40000 + (sec * 7 + i) % 90
            data = b"x" * (100 + 10 * (sec % 9))
            frames.append(frame(t0 + sec + i / 20, ab.tcp4_frame(data, flags=0x10, sport=sport, dport=443),
                                Direction.OUT if i % 3 else Direction.IN))
        frames.append(frame(t0 + sec + 0.7, ab.udp4_frame(dnsb.simple_query(HOSTILE[sec % len(HOSTILE)]), 53000 + sec % 20, 53)))
        resp = dnsb.header(1, qr=1, rcode=3, qd=1) + dnsb.question(dnsb.name(HOSTILE[(sec + 1) % len(HOSTILE)]))
        frames.append(frame(t0 + sec + 0.8, ab.udp4_frame(resp, 53, 53000 + sec % 20), Direction.IN))
        if sec % 5 == 0:
            frames.append(frame(t0 + sec + 0.9, ab.tcp6_frame(b"v6" * 20)))
    with PcapNgWriter(path) as w:
        for f in frames:
            w.write(f)


@dataclass
class World:
    tmp: Path
    api: Api
    base: dict[str, Any]
    port: int
    ctx: ApiContext
    _closed: list = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def publish(self, mutate=lambda d: None) -> int:
        snap = copy.deepcopy(self.base)
        mutate(snap)
        return self.api.hub.publish(lambda: snap)

    def restart(self) -> None:
        """同じポートで、サーバーだけを作り直す(クライアントの再接続の試験)。"""
        self.api.__exit__(None, None, None)
        self.start(self.port)

    def start(self, port: int = 0, **kw: Any) -> None:
        self.ctx.hub = SnapshotHub()  # 止めた hub は閉じている(Service も、起動のたびに作る)
        self.api = Api(self.ctx, port=port, **kw).__enter__()
        self.api.hub.publish(lambda: copy.deepcopy(self.base))


def make_world(tmp: Path) -> World:
    now = time.time()
    pcap = tmp / "w.pcapng"
    build_pcap(pcap, now)
    cfg, db = sqlite_cfg(tmp)
    svc = Service(cfg, pcap=pcap, install_signals=False, euid=lambda: 1000)
    assert svc.run() == 0
    view = svc.monitor.view(finished=True)
    repo = read_db(db)
    base = view_to_dict(view)
    counts = repo.counts()
    base["finished"] = False
    base["service"] = {"mode": "live", "agent": "agent に接続中", "storage": {
        "backend": "sqlite", "enabled": True, "down": False, "queued": 0, "lost": 0, "written_flows": counts.flows, "run_id": 1}}
    if not base["flows"]["top"]:  # フロー表は終了時に空になる実装なら、保存したフローから「いま続いているもの」の代わりを作る
        from netsentinel.core.models import FlowQuery
        base["flows"]["top"] = [f.to_dict() for f in repo.query_flows(FlowQuery(limit=8))]
    ctx = ApiContext(hub=SnapshotHub(), repo=repo, analysis=build_analysis(DetectConfig()), status=lambda: {"version": "e2e", "source": "w.pcapng", "uptime_s": 1.0, **base["service"]})
    api = Api(ctx).__enter__()
    world = World(tmp, api, base, api.port, ctx)
    world.publish()
    return world
