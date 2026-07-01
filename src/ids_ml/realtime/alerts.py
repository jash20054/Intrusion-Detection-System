from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class Alert:
    ts: float
    severity: str
    alert_type: str
    message: str
    src_ip: str
    dst_ip: str
    proto: str
    src_port: int
    dst_port: int
    model_label: str
    model_score: Optional[float] = None
    flow: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ts": self.ts,
            "severity": self.severity,
            "alert_type": self.alert_type,
            "message": self.message,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "proto": self.proto,
            "src_port": int(self.src_port),
            "dst_port": int(self.dst_port),
            "model_label": self.model_label,
            "model_score": self.model_score,
            "flow": self.flow,
        }


def severity_for(label: str, score: Optional[float]) -> str:
    lbl = (label or "").lower()
    if lbl == "normal":
        return "low"
    if score is not None and score >= 0.90:
        return "high"
    if lbl in ("malicious", "attack"):
        return "high"
    if lbl in ("suspicious", "anomalous", "anomaly"):
        return "medium"
    return "medium"


def guess_attack_type(flow: Dict[str, Any]) -> str:
    # Heuristics for demo-friendly alert labels from flow stats
    proto = str(flow.get("proto", ""))
    dst_port = int(flow.get("dst_port", 0) or 0)
    pkt_count = int(flow.get("pkt_count", 0) or 0)
    pps = float(flow.get("pps", 0.0) or 0.0)
    syn = int(flow.get("syn_count", 0) or 0)
    rst = int(flow.get("rst_count", 0) or 0)

    if proto == "TCP" and syn >= 5 and rst >= 3 and dst_port in (22, 21, 23, 25, 110, 143, 3389):
        return "Brute Force Attempt"
    if proto in ("TCP", "UDP") and pps >= 200 and pkt_count >= 200:
        return "DDoS Activity Suspected"
    if proto == "TCP" and syn >= 3 and pkt_count <= 20 and dst_port == 0:
        return "Port Scanning Detected"
    return "Suspicious Traffic"

