"""Connecteur d'exemple: webhook SIEM (QRadar, Nokia NetGuard...) -> CyberGIS.

Le SIEM POST ses detections vers /webhook; ce petit serveur les convertit
au format de /api/ingest/siem-event et les relaie. Adapte parse_siem_payload()
au payload reel de ton SIEM.

    pip install flask requests
    export CYBERGIS_API=https://localhost/api CYBERGIS_API_KEY=...
    python qradar_webhook_example.py     # ecoute sur :5001
"""
import os

import requests
from flask import Flask, jsonify, request

API_BASE = os.getenv("CYBERGIS_API", "http://localhost:8000/api")
API_KEY = os.getenv("CYBERGIS_API_KEY", "demo-connector-key-change-me")
VERIFY_TLS = os.getenv("VERIFY_TLS", "true").lower() != "false"

app = Flask(__name__)

SEVERITY_MAP = {"critical": "high", "high": "high", "medium": "medium", "low": "low", "info": "low"}


def parse_siem_payload(p: dict) -> dict:
    return {
        "site_code": p.get("site_code") or p.get("asset_site", "UNKNOWN"),
        "event_type": "attack" if p.get("category") == "intrusion" else "vulnerability",
        "name": p.get("description", p.get("rule_name", "Evenement SIEM")),
        "severity": SEVERITY_MAP.get(str(p.get("severity", "low")).lower(), "low"),
        "detail": p.get("details", ""),
    }


@app.route("/webhook", methods=["POST"])
def webhook():
    event = parse_siem_payload(request.get_json(force=True, silent=True) or {})
    try:
        r = requests.post(f"{API_BASE}/ingest/siem-event", json=event,
                          headers={"X-API-Key": API_KEY}, timeout=10, verify=VERIFY_TLS)
        r.raise_for_status()
    except requests.RequestException as exc:
        return jsonify({"status": "error", "detail": str(exc)}), 502
    return jsonify({"status": "forwarded", "cybergis_response": r.json()}), 202


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001)
