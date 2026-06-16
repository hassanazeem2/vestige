"""
flask dashboard.

simple web ui to see baselines, recent alerts, and details on flagged sessions.
runs at localhost:5000 by default. no auth - meant for local use during dev
and demos. in prod youd want to put this behind something.
"""

import json
from pathlib import Path
from flask import Flask, render_template, jsonify, request

from .baseline import BaselineStore


def create_app(baseline_path="data/baselines.pkl", alerts_path="data/alerts.jsonl"):
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent.parent / "templates"),
        static_folder=str(Path(__file__).parent.parent / "static"),
    )

    store = BaselineStore(baseline_path)
    store.load()

    app.config["alerts_path"] = Path(alerts_path)
    app.config["store"] = store

    @app.route("/")
    def index():
        # main page just renders the template - data comes from the api endpoints
        return render_template("dashboard.html")

    @app.route("/api/summary")
    def api_summary():
        # quick stats for the top of the dashboard
        alerts = _load_alerts(app.config["alerts_path"])
        return jsonify({
            "baseline_summary": store.summary(),
            "alert_count": len(alerts),
            "high_severity_count": sum(1 for a in alerts if a.get("z_score", 0) > 5),
        })

    @app.route("/api/principals")
    def api_principals():
        # list all principals we have baselines for, with their basic stats
        return jsonify(store.summary()["principals"])

    @app.route("/api/principal/<path:principal>")
    def api_principal_detail(principal):
        # full baseline detail for one principal
        baseline = store.get(principal)
        if not baseline:
            return jsonify({"error": "not found"}), 404

        # cant jsonify numpy arrays and sets directly so we convert
        return jsonify({
            "name": principal,
            "event_count": baseline["event_count"],
            "hour_dist": baseline["hour_dist"].tolist(),
            "dow_dist": baseline["dow_dist"].tolist(),
            "source_ips": list(baseline["source_ips"]),
            "regions": baseline["regions"],
            "user_agents": list(baseline["user_agents"]),
            "service_dist": baseline["service_dist"],
            "error_rate": baseline["error_rate"],
            "write_ratio": baseline["write_ratio"],
            "ngram_count": len(baseline["ngrams"]),
        })

    @app.route("/api/alerts")
    def api_alerts():
        # all alerts, newest first
        alerts = _load_alerts(app.config["alerts_path"])
        alerts.sort(key=lambda a: a.get("timestamp", ""), reverse=True)
        return jsonify(alerts)

    return app


def _load_alerts(path):
    # read the jsonl alerts file. tolerate missing or empty
    if not path.exists():
        return []
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out
