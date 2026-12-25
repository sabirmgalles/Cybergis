"""Connecteur d'exemple: sonde reseau -> CyberGIS Telecom.

Remplace poll_real_metrics() par un vrai appel SNMP/NetFlow/API equipementier
(ex: pysnmp). Le reste (auth par cle d'API, boucle, erreurs) est reutilisable.

    export CYBERGIS_API=https://localhost/api
    export CYBERGIS_API_KEY=<cle creee via POST /api/auth/api-keys>
    python snmp_poller_example.py
"""
import os
import random
import time

import requests

API_BASE = os.getenv("CYBERGIS_API", "http://localhost:8000/api")
API_KEY = os.getenv("CYBERGIS_API_KEY", "demo-connector-key-change-me")
INTERVAL = int(os.getenv("POLL_INTERVAL_SECONDS", "30"))
VERIFY_TLS = os.getenv("VERIFY_TLS", "true").lower() != "false"  # false pour le cert auto-signe de dev

# En vrai: liste issue de ton inventaire (CMDB, NetBox...)
MONITORED_SITES = ["TN-TUN-01", "TN-ARI-02", "TN-SFX-03", "TN-SOU-04"]


def poll_real_metrics(site_code: str) -> dict:
    """A REMPLACER par une vraie mesure (SNMP IF-MIB, NetFlow, API...)."""
    return {
        "site_code": site_code,
        "latency_ms": round(random.uniform(5, 30), 1),
        "uptime_pct": round(random.uniform(97, 100), 2),
        "throughput_gbps": round(random.uniform(5, 40), 1),
        "traffic_in_gbps": round(random.uniform(1, 10), 1),
        "traffic_out_gbps": round(random.uniform(1, 10), 1),
        "users_connected": random.randint(500, 20000),
    }


def push(metrics: dict) -> None:
    r = requests.post(f"{API_BASE}/ingest/telemetry", json=metrics,
                      headers={"X-API-Key": API_KEY}, timeout=10, verify=VERIFY_TLS)
    r.raise_for_status()
    print(f"[{metrics['site_code']}] envoye -> risque {r.json().get('risk_score')}")


def main():
    print(f"Connecteur demarre. API: {API_BASE}")
    while True:
        for code in MONITORED_SITES:
            try:
                push(poll_real_metrics(code))
            except requests.RequestException as exc:
                print(f"[{code}] erreur d'envoi: {exc}")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
