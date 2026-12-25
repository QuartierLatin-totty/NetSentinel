"""MonitorView を JSON にできる辞書にする(`live --json` と API が同じ形を使う)。"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from netsentinel.core.models import TrafficPoint
from netsentinel.service.monitor import MonitorView

RATE_WINDOW_S = 5  # 速度は直近の「終わった」5 秒の平均(1 秒だけだと揺れが大きい)


def iso(ts_ns: int) -> str:
    return datetime.fromtimestamp(ts_ns / 1e9, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def recent_rate(points: tuple[TrafficPoint, ...], n: int = RATE_WINDOW_S) -> tuple[float, float]:
    """直近 n 本の(終わった)1 秒バケットの平均 → (パケット/秒, bit/秒)。"""
    tail = points[-n:]
    if not tail:
        return 0.0, 0.0
    seconds = sum(p.width_s for p in tail)
    return sum(p.counters.packets for p in tail) / seconds, sum(p.counters.bytes for p in tail) * 8 / seconds


def alerts_dict(view: MonitorView) -> dict[str, Any]:
    d = view.detect
    if d is None:
        return {"enabled": False}
    return {"enabled": True, **d.to_dict(), "recent": [a.to_dict() for a in view.recent_alerts]}


def view_to_dict(view: MonitorView) -> dict[str, Any]:
    st = view.stats
    pps, bps = recent_rate(st.seconds)
    fs = view.flow_stats
    return {
        "time": iso(st.now_ns), "source": view.source, "elapsed_s": round(view.elapsed_s, 3), "finished": view.finished,
        "rate": {"pps": pps, "bps": bps, "window_s": min(RATE_WINDOW_S, len(st.seconds))},
        "stats": st.to_dict(), "health": view.health.to_dict(),
        "flows": {"active": fs.flows_active, "unanswered": fs.flows_unanswered, "created": fs.flows_created,
                  "exported": fs.exported, "evicted": fs.evicted, "peak_active": fs.peak_active,
                  "top": [r.to_dict() for r in view.top_flows]},
        "pipeline": {"frames_in": view.pipeline.frames_in, "frames_dropped": view.pipeline.frames_dropped,
                     "kernel_drops": view.pipeline.source.kernel_drops, "agent_drops": view.pipeline.source.agent_drops,
                     "queue_depth": view.pipeline.queue_depth, "queue_bytes": view.pipeline.queue_bytes, "queue_bytes_peak": view.pipeline.queue_bytes_peak},
        "analysis": {"packets": view.analysis.packets, "internal_errors": view.analysis.internal_errors},
        "alerts": alerts_dict(view),
    }
