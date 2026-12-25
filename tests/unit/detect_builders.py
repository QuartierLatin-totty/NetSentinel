"""検知のテスト用の部品: FlowRecord / PacketSummary / DNS パケットを、検知器に直接渡せる形で作る(パーサ・フロー表を通さない)。"""

from __future__ import annotations

import ipaddress
from dataclasses import replace

from flow_builders import ACK, FIN, NS, RST, SYN, pkt

import dns_builders as dnsb
from netsentinel.core.models import Alert, Direction, EndReason, FlowRecord, LinkType, PacketSummary, RawFrame, TcpState
from netsentinel.detect import BaselineConfig, DetectConfig, DetectionEngine, HistoryConfig
from netsentinel.detect.base import DetectContext
from netsentinel.detect.netset import PRIVATE_NETWORKS, parse_set

__all__ = ["ACK", "FIN", "NS", "RST", "SYN", "Sink", "ctx", "dns_pkt", "engine_with", "flow", "frame_for", "pkt", "probe", "syn", "synack"]


def a(text: str) -> bytes:
    return ipaddress.ip_address(text).packed


def ctx(loopback: frozenset[int] = frozenset()) -> DetectContext:
    return DetectContext(home=parse_set(PRIVATE_NETWORKS), loopback_ifindexes=loopback)


class Sink:
    """検知器の emit の受け皿(アラートを溜める)。"""

    def __init__(self) -> None:
        self.alerts: list[Alert] = []

    def __call__(self, alert: Alert) -> None:
        self.alerts.append(alert)

    def kinds(self) -> list[str]:
        return [a.kind for a in self.alerts]


def flow(client: str = "10.0.0.5", server: str = "198.51.100.7", *, sport: int = 50000, dport: int = 443, proto: int = 6, start: float = 0.0,
         end: float | None = None, c2s_packets: int = 3, s2c_packets: int = 2, c2s_payload: int = 0, s2c_payload: int = 0, answered: bool = True,
         midstream: bool = False, fin: int = 0, rst: int = 0, c2s_bytes: int = 200, flow_id: int = 1) -> FlowRecord:
    end = start + 1 if end is None else end
    return FlowRecord(
        flow_id=flow_id, segment=0, ip_version=6 if ":" in client else 4, proto=proto, vlan=-1, client_addr=a(client), client_port=sport,
        server_addr=a(server), server_port=dport, start_ns=round(start * NS), end_ns=round(end * NS), c2s_packets=c2s_packets, c2s_bytes=c2s_bytes,
        c2s_payload=c2s_payload, s2c_packets=s2c_packets if answered else 0, s2c_bytes=100 if answered else 0, s2c_payload=s2c_payload,
        c2s_tcp_flags=0x02, s2c_tcp_flags=0x12 if answered else 0, syn_count=1, fin_count=fin, rst_count=rst, anomalous_packets=0,
        tcp_state=TcpState.SYN_SENT if not answered else TcpState.CLOSED, midstream=midstream, answered=answered, end_reason=EndReason.IDLE_TIMEOUT)


def probe(client: str, server: str, dport: int, t: float, **kw) -> FlowRecord:
    """ポートスキャンの「探り」: 応答の無い SYN 1 個。"""
    return flow(client, server, dport=dport, start=t, end=t, c2s_packets=1, answered=False, **kw)


def syn(t: float, src: str, dst: str, *, sport: int = 40000, dport: int = 443, flags: int = SYN, **kw) -> PacketSummary:
    return pkt(t, src, sport, dst, dport, flags=flags, **kw)


def synack(t: float, server: str, client: str, *, sport: int = 443, dport: int = 40000, **kw) -> PacketSummary:
    return pkt(t, server, sport, client, dport, flags=SYN | ACK, **kw)


def frame_for(s: PacketSummary, data: bytes = b"") -> RawFrame:
    body = b"\x00" * (s.payload_off or 0) + data
    return RawFrame(ts_ns=s.ts_ns, data=body, wire_len=len(body), cap_len=len(body), ifindex=s.ifindex, link_type=LinkType.ETHERNET,
                    direction=s.direction, iface="eth0")


def dns_pkt(t: float, src: str, dst: str, message: bytes, *, sport: int = 40000, dport: int = 53, direction: Direction = Direction.OUT,
            ifindex: int = 1, pflags: int = 0) -> tuple[RawFrame, PacketSummary]:
    s = pkt(t, src, sport, dst, dport, proto=17, payload=len(message), direction=direction, ifindex=ifindex, pflags=pflags)
    return frame_for(s, message), s


def dns_query_pkt(t: float, client: str, qname: str, resolver: str = "10.0.0.1", **kw) -> tuple[RawFrame, PacketSummary]:
    return dns_pkt(t, client, resolver, dnsb.simple_query(qname), sport=kw.pop("sport", 40000), dport=53, **kw)


def dns_nx_pkt(t: float, client: str, qname: str, resolver: str = "10.0.0.1", **kw) -> tuple[RawFrame, PacketSummary]:
    msg = dnsb.header(1, qr=1, rcode=3, qd=1) + dnsb.question(dnsb.name(qname))
    return dns_pkt(t, resolver, client, msg, sport=53, dport=kw.pop("dport", 40000), **kw)


def engine_with(det_factory, cfg: DetectConfig | None = None, *, history: bool = False, tls: bool = False, **kw) -> tuple[DetectionEngine, Sink]:
    """検知器 1 つだけを載せた DetectionEngine と、配信先の Sink。det_factory(emit, ctx) → Detector。
    history=True のときだけ、「初めて」の記録(Step 18)を持つ(検知器 1 つの試験に、履歴の影響が混ざらないように、既定では持たない)。"""
    sink = Sink()
    holder: list = []
    cfg = cfg or DetectConfig()
    if not history:
        cfg = replace(cfg, history=HistoryConfig(enabled=False), baseline=BaselineConfig(enabled=False))
    eng = DetectionEngine(cfg, on_alert=[sink], detectors=[], with_history=history, with_tls=tls, **kw)
    det = det_factory(eng._emit, eng.ctx)  # noqa: SLF001
    eng._dets.append(det)  # noqa: SLF001
    eng._cooldown[det.name] = det.cooldown_s  # noqa: SLF001
    eng._key_dst[det.name] = det.key_by_dst  # noqa: SLF001
    eng._pkt = [d for d in eng._dets if d.wants_packets]  # noqa: SLF001
    eng._flow = [d for d in eng._dets if d.wants_flows]  # noqa: SLF001
    eng._evt = [d for d in eng._dets if d.wants_events]  # noqa: SLF001
    eng._feat = [d for d in eng._dets if d.wants_features]  # noqa: SLF001
    eng._hist = [d for d in eng._dets if d.wants_history]  # noqa: SLF001
    eng._tls = [d for d in eng._dets if getattr(d, "wants_tls", False)]  # noqa: SLF001
    holder.append(det)
    return eng, sink


def cut(pair: tuple[RawFrame, PacketSummary], snaplen: int) -> tuple[RawFrame, PacketSummary]:
    """キャプチャの切り詰め(snaplen)を再現する: フレームの先頭 snaplen バイトだけを残す(wire_len と要約は元のまま)。"""
    frame, s = pair
    return replace(frame, data=frame.data[:snaplen], cap_len=min(frame.cap_len, snaplen)), s
