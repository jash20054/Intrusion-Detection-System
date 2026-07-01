from __future__ import annotations

from typing import Any, Dict, Iterable, Iterator, Optional

from ids_ml.capture.scapy_ingest import PacketRecord
from ids_ml.features.flow import FlowAggregator


def records_to_flow_features(
    records: Iterable[PacketRecord],
    *,
    idle_timeout_s: float = 10.0,
    max_flow_age_s: float = 120.0,
) -> Iterator[Dict[str, Any]]:
    agg = FlowAggregator(idle_timeout_s=idle_timeout_s, max_flow_age_s=max_flow_age_s)
    last_ts: Optional[float] = None
    for rec in records:
        last_ts = rec.ts
        agg.update(
            ts=rec.ts,
            src_ip=rec.src_ip,
            dst_ip=rec.dst_ip,
            src_port=rec.src_port,
            dst_port=rec.dst_port,
            proto=rec.proto,
            size=rec.size,
            tcp_flags=rec.tcp_flags,
        )
        # flush using current packet timestamp as "now"
        yield from agg.flush_ready(now_ts=rec.ts)
    # flush remaining flows at end
    if last_ts is not None:
        yield from agg.flush_ready(now_ts=last_ts + idle_timeout_s + 0.001)
    yield from agg.flush_all()

