from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from flask import Flask, jsonify, render_template, request


def _read_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _tail_jsonl(path: Path, limit: int = 200) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    items: List[Dict[str, Any]] = []
    try:
        with path.open("rb") as f:
            f.seek(0, 2)
            size = f.tell()
            chunk = min(size, 512 * 1024)
            f.seek(size - chunk)
            data = f.read().decode("utf-8", errors="ignore")
        lines = [ln for ln in data.splitlines() if ln.strip()]
        for ln in reversed(lines):
            try:
                items.append(json.loads(ln))
            except Exception:
                continue
            if len(items) >= limit:
                break
        return items
    except Exception:
        return []


def _read_metrics(reports_root: Path) -> Dict[str, Any]:
    """Read train_metrics.json from the reports directory."""
    p = reports_root / "train_metrics.json"
    return _read_json(p)


def create_app(*, stats_path: str, alerts_path: str, reports_path: str | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")

    stats_p = Path(stats_path)
    alerts_p = Path(alerts_path)
    reports_p = Path(reports_path) if reports_path else Path(stats_path).parents[2] / "reports"

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/stats")
    def api_stats():
        stats = _read_json(stats_p)
        stats["source"] = str(stats_p)
        return jsonify(stats)

    @app.get("/api/alerts")
    def api_alerts():
        limit = int(request.args.get("limit", "200"))
        items = _tail_jsonl(alerts_p, limit=limit)
        return jsonify({"items": items, "source": str(alerts_p)})

    @app.get("/api/metrics")
    def api_metrics():
        metrics = _read_metrics(reports_p)
        return jsonify(metrics)

    return app
