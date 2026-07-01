from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, Iterator, List, Optional, Tuple

import pandas as pd
from collections import defaultdict, deque

from ids_ml.capture.scapy_ingest import packet_to_record
from ids_ml.features.flow import FlowAggregator
from ids_ml.ml.artifacts import SklearnArtifact, load_sklearn_artifact
from ids_ml.realtime.alerts import Alert, severity_for


@dataclass
class LiveStats:
    start_ts: float
    packets_seen: int = 0
    flows_emitted: int = 0
    alerts_emitted: int = 0
    proto_counts: Dict[str, int] = None  # type: ignore

    def __post_init__(self) -> None:
        if self.proto_counts is None:
            self.proto_counts = defaultdict(int)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "start_ts": self.start_ts,
            "uptime_s": max(0.0, time.time() - self.start_ts),
            "packets_seen": self.packets_seen,
            "flows_emitted": self.flows_emitted,
            "alerts_emitted": self.alerts_emitted,
            "proto_counts": dict(self.proto_counts),
        }


class BehaviorHeuristics:
    """
    Simple rolling-window behavior heuristics to label common IDS alert types.
    This complements the ML label for demo realism.
    """

    def __init__(self, window_s: float = 30.0):
        self.window_s = float(window_s)
        self.src_to_ports: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self.dst_to_rate: Dict[str, Deque[Tuple[float, float]]] = defaultdict(deque)
        self.src_dst_port_repeats: Dict[Tuple[str, str, int], Deque[float]] = defaultdict(deque)

    def _prune(self, dq: Deque, now: float) -> None:
        while dq and (now - dq[0][0] if isinstance(dq[0], tuple) else now - dq[0]) > self.window_s:
            dq.popleft()

    def infer_type(self, flow: Dict[str, Any]) -> Optional[str]:
        now = float(time.time())
        src = str(flow.get("src_ip", ""))
        dst = str(flow.get("dst_ip", ""))
        dst_port = int(flow.get("dst_port", 0) or 0)
        pps = float(flow.get("pps", 0.0) or 0.0)
        pkt_count = int(flow.get("pkt_count", 0) or 0)
        proto = str(flow.get("proto", ""))

        # Port scanning: many distinct destination ports targeted by a source in window
        ports_dq = self.src_to_ports[src]
        ports_dq.append((now, dst_port))
        self._prune(ports_dq, now)
        distinct_ports = len({p for _, p in ports_dq if p > 0})
        if distinct_ports >= 20 and proto == "TCP":
            return "Port Scanning Detected"

        # DDoS-like: many high-pps flows toward same destination IP in window
        rate_dq = self.dst_to_rate[dst]
        rate_dq.append((now, pps))
        self._prune(rate_dq, now)
        if len(rate_dq) >= 25 and sum(r for _, r in rate_dq) >= 2000:
            return "DDoS Activity Suspected"

        # Brute-force-like: repeated attempts to common auth ports
        key = (src, dst, dst_port)
        rep_dq = self.src_dst_port_repeats[key]
        rep_dq.append(now)
        while rep_dq and (now - rep_dq[0]) > self.window_s:
            rep_dq.popleft()
        if dst_port in (21, 22, 23, 25, 110, 143, 3389, 5900) and len(rep_dq) >= 12:
            return "Brute Force Attempt"

        # Packet flooding suspicion
        if pkt_count >= 500 and pps >= 300:
            return "Suspicious Packet Flooding"

        return None


class RealtimeIDSEngine:
    def __init__(
        self,
        *,
        model_path: str,
        idle_timeout_s: float = 5.0,
        max_flow_age_s: float = 60.0,
        alert_threshold: float = 0.60,
        out_alerts_jsonl: str,
        out_stats_json: str,
    ):
        self.log = logging.getLogger("realtime_ids")
        self.artifact: SklearnArtifact = load_sklearn_artifact(model_path)
        self.agg = FlowAggregator(idle_timeout_s=idle_timeout_s, max_flow_age_s=max_flow_age_s)
        self.heur = BehaviorHeuristics(window_s=30.0)
        self.alert_threshold = float(alert_threshold)
        self.stats = LiveStats(start_ts=time.time())

        self.out_alerts = Path(out_alerts_jsonl)
        self.out_stats = Path(out_stats_json)
        self.out_alerts.parent.mkdir(parents=True, exist_ok=True)
        self.out_stats.parent.mkdir(parents=True, exist_ok=True)

    def on_packet(self, pkt: Any) -> None:
        rec = packet_to_record(pkt)
        if rec is None:
            return
        self.stats.packets_seen += 1
        self.stats.proto_counts[rec.proto] += 1
        self.agg.update(
            ts=rec.ts,
            src_ip=rec.src_ip,
            dst_ip=rec.dst_ip,
            src_port=rec.src_port,
            dst_port=rec.dst_port,
            proto=rec.proto,
            size=rec.size,
            tcp_flags=rec.tcp_flags,
        )

        # flush any flows ready at this timestamp
        for flow in self.agg.flush_ready(now_ts=rec.ts):
            self._handle_flow(flow)

    def flush(self) -> None:
        for flow in self.agg.flush_ready():
            self._handle_flow(flow)

    def _handle_flow(self, flow: Dict[str, Any]) -> None:
        self.stats.flows_emitted += 1
        df = pd.DataFrame([flow])
        preds = self.artifact.predict(df)
        pred_id = int(preds[0])
        label = self.artifact.id_to_label.get(pred_id, str(pred_id))

        score: Optional[float] = None
        probs = self.artifact.predict_proba(df)
        if probs is not None:
            score = float(probs[0][pred_id])

        # Decide whether to alert: anything not "normal" OR low-confidence weirdness
        should_alert = (label.lower() != "normal") or (score is not None and score < self.alert_threshold)
        if not should_alert:
            self._write_stats()
            return

        alert_type = self.heur.infer_type(flow) or ("Anomalous Activity" if label.lower() == "suspicious" else "Malicious Traffic")
        sev = severity_for(label, score)
        msg = f"{alert_type} | {label}"
        alert = Alert(
            ts=time.time(),
            severity=sev,
            alert_type=alert_type,
            message=msg,
            src_ip=str(flow.get("src_ip", "")),
            dst_ip=str(flow.get("dst_ip", "")),
            proto=str(flow.get("proto", "")),
            src_port=int(flow.get("src_port", 0) or 0),
            dst_port=int(flow.get("dst_port", 0) or 0),
            model_label=label,
            model_score=score,
            flow=flow,
        )
        self._emit_alert(alert)
        self._write_stats()

    def _emit_alert(self, alert: Alert) -> None:
        self.stats.alerts_emitted += 1
        with self.out_alerts.open("a", encoding="utf-8") as f:
            f.write(json.dumps(alert.to_dict()) + "\n")
        self.log.warning(
            "%s | severity=%s src=%s:%s dst=%s:%s proto=%s score=%s",
            alert.alert_type,
            alert.severity,
            alert.src_ip,
            alert.src_port,
            alert.dst_ip,
            alert.dst_port,
            alert.proto,
            f"{alert.model_score:.3f}" if alert.model_score is not None else "n/a",
        )

    def _write_stats(self) -> None:
        self.out_stats.write_text(json.dumps(self.stats.to_dict(), indent=2), encoding="utf-8")

