from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, Optional, Tuple

import numpy as np


FlowKey = Tuple[str, str, int, int, str]  # src_ip, dst_ip, src_port, dst_port, proto


def _safe_int(x: Any, default: int = 0) -> int:
    try:
        return int(x)
    except Exception:
        return default


@dataclass
class FlowStats:
    key: FlowKey
    first_ts: float
    last_ts: float
    pkt_count: int = 0
    byte_count: int = 0
    pkt_sizes: list[int] = field(default_factory=list)
    tcp_flags_or: int = 0
    syn_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    ack_count: int = 0
    psh_count: int = 0
    urg_count: int = 0

    def update(self, ts: float, size: int, tcp_flags: Optional[int]) -> None:
        self.last_ts = max(self.last_ts, ts)
        self.pkt_count += 1
        self.byte_count += size
        self.pkt_sizes.append(size)
        if tcp_flags is None:
            return
        f = _safe_int(tcp_flags, 0)
        self.tcp_flags_or |= f
        # TCP flags bitmasks (standard): FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20
        if f & 0x02:
            self.syn_count += 1
        if f & 0x01:
            self.fin_count += 1
        if f & 0x04:
            self.rst_count += 1
        if f & 0x10:
            self.ack_count += 1
        if f & 0x08:
            self.psh_count += 1
        if f & 0x20:
            self.urg_count += 1

    @property
    def duration_s(self) -> float:
        return max(0.0, self.last_ts - self.first_ts)

    def to_features(self) -> Dict[str, Any]:
        sizes = np.asarray(self.pkt_sizes, dtype=float) if self.pkt_sizes else np.asarray([0.0])
        src_ip, dst_ip, src_port, dst_port, proto = self.key
        dur = self.duration_s
        pps = float(self.pkt_count) / dur if dur > 0 else float(self.pkt_count)
        bps = float(self.byte_count) / dur if dur > 0 else float(self.byte_count)
        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "proto": proto,
            "flow_duration_s": dur,
            "pkt_count": self.pkt_count,
            "byte_count": self.byte_count,
            "pkt_size_mean": float(np.mean(sizes)),
            "pkt_size_std": float(np.std(sizes)),
            "pkt_size_min": float(np.min(sizes)),
            "pkt_size_max": float(np.max(sizes)),
            "pps": pps,
            "bps": bps,
            "tcp_flags_or": self.tcp_flags_or,
            "syn_count": self.syn_count,
            "fin_count": self.fin_count,
            "rst_count": self.rst_count,
            "ack_count": self.ack_count,
            "psh_count": self.psh_count,
            "urg_count": self.urg_count,
        }


class FlowAggregator:
    """
    Aggregates packets into 5-tuple flows and emits flow feature dicts.

    The aggregation is time-windowed: flows are flushed when idle longer than `idle_timeout_s`
    or when older than `max_flow_age_s`.
    """

    def __init__(self, idle_timeout_s: float = 10.0, max_flow_age_s: float = 120.0):
        self.idle_timeout_s = float(idle_timeout_s)
        self.max_flow_age_s = float(max_flow_age_s)
        self._flows: Dict[FlowKey, FlowStats] = {}

    def update(
        self,
        *,
        ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
        size: int,
        tcp_flags: Optional[int] = None,
    ) -> None:
        key: FlowKey = (src_ip, dst_ip, int(src_port), int(dst_port), str(proto))
        if key not in self._flows:
            self._flows[key] = FlowStats(key=key, first_ts=ts, last_ts=ts)
        self._flows[key].update(ts=ts, size=int(size), tcp_flags=tcp_flags)

    def flush_ready(self, now_ts: Optional[float] = None) -> Iterator[Dict[str, Any]]:
        now = time.time() if now_ts is None else float(now_ts)
        to_delete: list[FlowKey] = []
        for key, flow in self._flows.items():
            idle = now - flow.last_ts
            age = now - flow.first_ts
            if idle >= self.idle_timeout_s or age >= self.max_flow_age_s:
                yield flow.to_features()
                to_delete.append(key)
        for key in to_delete:
            self._flows.pop(key, None)

    def flush_all(self) -> Iterator[Dict[str, Any]]:
        for flow in list(self._flows.values()):
            yield flow.to_features()
        self._flows.clear()

