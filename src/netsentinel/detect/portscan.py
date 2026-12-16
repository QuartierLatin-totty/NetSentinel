"""ポートスキャンの検知(フローの記録から)。

「探り」の接続 = TCP で、どちらの向きにもデータ(ペイロード)が流れず、パケットが少ない(10 個以下)フロー。
  * 応答の無い SYN(フィルタされたポート)、RST で断られたもの(閉じたポート)、ハンドシェイク直後に切られたもの(接続スキャン・
    半開スキャンで開いていたポート)のすべてが当てはまる。正常な通信は、データを送る(TLS のハンドシェイクもペイロード)。
  * 送信元ごとに、直近 window_s 秒の探りを、(宛先, ポート)の組で数える。
      vertical:   同じ宛先の、違うポートが min_ports 個以上
      horizontal: 同じポートを、違う宛先 min_hosts 台以上に
フローは終わってから届くので、応答の無い探りは、フローの無応答タイムアウト(既定 30 秒)の分だけ遅れて見える。
UDP / ICMP のスキャンは対象外(UDP は「応答が無い」のが普通で、区別できない)。
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field

from netsentinel.core.models import Alert, FlowRecord, Severity, evidence
from netsentinel.detect.base import NS, Detector, DetectContext, Emit, confidence_for
from netsentinel.detect.config import PortScanConfig
from netsentinel.detect.netset import ip_text

PROBE_MAX_PACKETS = 10


@dataclass(slots=True)
class _Source:
    events: deque = field(default_factory=deque)  # (ts_ns, dst, dport) 古い順
    by_dst: dict = field(default_factory=dict)  # dst → {dport: 件数}
    by_port: dict = field(default_factory=dict)  # dport → {dst: 件数}
    latest: int = 0

    def add(self, ts: int, dst: bytes, dport: int) -> None:
        self.events.append((ts, dst, dport))
        d = self.by_dst.setdefault(dst, {})
        d[dport] = d.get(dport, 0) + 1
        p = self.by_port.setdefault(dport, {})
        p[dst] = p.get(dst, 0) + 1
        if ts > self.latest:
            self.latest = ts

    def pop_oldest(self) -> None:
        _ts, dst, dport = self.events.popleft()
        d = self.by_dst[dst]
        if d[dport] <= 1:
            del d[dport]
            if not d:
                del self.by_dst[dst]
        else:
            d[dport] -= 1
        p = self.by_port[dport]
        if p[dst] <= 1:
            del p[dst]
            if not p:
                del self.by_port[dport]
        else:
            p[dst] -= 1


def is_probe(r: FlowRecord) -> bool:
    return (r.proto == 6 and not r.midstream and r.c2s_payload == 0 and r.s2c_payload == 0
            and r.c2s_packets + r.s2c_packets <= PROBE_MAX_PACKETS)


class PortScanDetector(Detector):
    name = "port_scan"
    key_by_dst = False  # 多数のホストを順に調べるスキャンは、ホストごとではなく、送信元ごとに 1 件
    wants_flows = True

    def __init__(self, cfg: PortScanConfig, emit: Emit, ctx: DetectContext) -> None:
        super().__init__(emit, ctx)
        self.cfg = cfg
        self.cooldown_s = cfg.cooldown_s
        self._window_ns = int(cfg.window_s * NS)
        self._ignore = frozenset(cfg.ignore_ports)
        self._src: OrderedDict[bytes, _Source] = OrderedDict()  # 最後に動いた順(古いものが先頭)

    def on_flow(self, r: FlowRecord) -> None:
        if not is_probe(r) or r.server_port in self._ignore:
            return
        cfg = self.cfg
        ts = r.end_ns
        st = self._src.get(r.client_addr)
        if st is None:
            if len(self._src) >= cfg.max_sources:
                self._src.popitem(last=False)  # いちばん古い送信元を忘れる(上限)
            st = self._src[r.client_addr] = _Source()
        else:
            self._src.move_to_end(r.client_addr)
        cutoff = max(st.latest, ts) - self._window_ns
        while st.events and st.events[0][0] < cutoff:
            st.pop_oldest()
        if len(st.events) >= cfg.max_events_per_source:
            st.pop_oldest()
        st.add(ts, r.server_addr, r.server_port)
        ports = st.by_dst[r.server_addr]
        n = len(ports)
        if n >= cfg.min_ports and (n == cfg.min_ports or n % cfg.min_ports == 0):
            self._alert("vertical", r, ts, n, sorted(ports))
        hosts = st.by_port[r.server_port]
        n = len(hosts)
        if n >= cfg.min_hosts and (n == cfg.min_hosts or n % cfg.min_hosts == 0):
            self._alert("horizontal", r, ts, n, sorted(hosts))

    def _alert(self, kind: str, r: FlowRecord, ts: int, n: int, sample: list) -> None:
        cfg = self.cfg
        src = ip_text(r.client_addr)
        outside = r.client_addr not in self.ctx.home
        where = "外部から" if outside else "内部の機器から"
        if kind == "vertical":
            dst = ip_text(r.server_addr)
            msg = f"{where} {src} が {dst} の {n} 個のポートに、{cfg.window_s:g} 秒以内に接続を試みました(応答なし・すぐ切断): ポートスキャンの疑い"
            details = {"ports": n, "sample_ports": sample[:10], "window_s": cfg.window_s, "threshold": cfg.min_ports}
            details.update(evidence(observed=n, threshold=cfg.min_ports, unit="ポート", window_s=cfg.window_s,
                                    features={"ports": n, "direction": "inbound" if outside else "internal"}, sample=sample[:10]))
            hi, conf = cfg.min_ports * 4, confidence_for(n, cfg.min_ports)
        else:
            dst = ""
            msg = f"{where} {src} が、ポート {r.server_port} を {n} 台の相手に、{cfg.window_s:g} 秒以内に試みました(応答なし・すぐ切断): ネットワーク探索の疑い"
            details = {"port": r.server_port, "hosts": n, "sample_hosts": [ip_text(h) for h in sample[:5]], "window_s": cfg.window_s,
                       "threshold": cfg.min_hosts}
            details.update(evidence(observed=n, threshold=cfg.min_hosts, unit="台", window_s=cfg.window_s,
                                    features={"hosts": n, "port": r.server_port}, sample=[ip_text(h) for h in sample[:5]]))
            hi, conf = cfg.min_hosts * 4, confidence_for(n, cfg.min_hosts)
        details["direction"] = "inbound" if outside else "internal"
        self._emit(Alert(ts, self.name, kind, Severity.HIGH if n >= hi else Severity.MEDIUM, src, dst, msg, details,
                         confidence=conf))

    def tick(self, now_ns: int) -> None:
        cutoff = now_ns - self._window_ns
        while self._src:
            key, st = next(iter(self._src.items()))
            if st.latest >= cutoff:
                break
            del self._src[key]

    def tracked(self) -> int:
        return len(self._src)
