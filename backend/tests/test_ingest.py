from tests.conftest import auth_headers

KEY = {"X-API-Key": "demo-connector-key-change-me"}


def test_requires_api_key(client):
    assert client.post("/api/ingest/telemetry", json={"site_code": "TN-TUN-01"}).status_code == 401


def test_rejects_bad_api_key(client):
    r = client.post("/api/ingest/telemetry", json={"site_code": "TN-TUN-01"}, headers={"X-API-Key": "nope"})
    assert r.status_code == 401


def test_telemetry_updates_site(client, viewer_token):
    r = client.post("/api/ingest/telemetry",
                    json={"site_code": "TN-TUN-01", "latency_ms": 77.5, "users_connected": 1234}, headers=KEY)
    assert r.status_code == 202
    sid = client.get("/api/sites", params={"q": "TN-TUN-01"}, headers=auth_headers(viewer_token)).json()[0]["id"]
    d = client.get(f"/api/sites/{sid}", headers=auth_headers(viewer_token)).json()
    assert d["latency_ms"] == 77.5 and d["users_connected"] == 1234


def test_unknown_site(client):
    assert client.post("/api/ingest/telemetry", json={"site_code": "NOPE"}, headers=KEY).status_code == 404


def test_siem_attack_marks_under_attack(client, viewer_token):
    r = client.post("/api/ingest/siem-event", headers=KEY,
                    json={"site_code": "TN-SOU-04", "event_type": "attack", "name": "Intrusion", "severity": "high"})
    assert r.status_code == 202
    s = client.get("/api/sites", params={"q": "TN-SOU-04"}, headers=auth_headers(viewer_token)).json()[0]
    assert s["status"] == "under_attack"


def test_siem_vulnerability(client):
    r = client.post("/api/ingest/siem-event", headers=KEY,
                    json={"site_code": "TN-KAI-08", "event_type": "vulnerability", "name": "CVE", "severity": "medium"})
    assert r.status_code == 202


def test_siem_invalid_event_type(client):
    r = client.post("/api/ingest/siem-event", headers=KEY,
                    json={"site_code": "TN-KAI-08", "event_type": "bogus", "name": "x", "severity": "low"})
    assert r.status_code == 400


def test_label_risk_log(client, operator_token):
    c = client.get("/api/risk-log/unlabeled-count", headers=auth_headers(operator_token)).json()
    assert c["total"] > 0
    from app.database import SessionLocal
    from app import models
    db = SessionLocal()
    log_id = db.query(models.RiskFeatureLog).first().id
    db.close()
    r = client.patch(f"/api/risk-log/{log_id}/label", params={"label": 42}, headers=auth_headers(operator_token))
    assert r.status_code == 200
    assert client.get("/api/risk-log/unlabeled-count", headers=auth_headers(operator_token)).json()["labeled"] >= 1


def test_label_out_of_range(client, operator_token):
    r = client.patch("/api/risk-log/x/label", params={"label": 500}, headers=auth_headers(operator_token))
    assert r.status_code == 400


def test_viewer_cannot_see_risk_log(client, viewer_token):
    assert client.get("/api/risk-log/unlabeled-count", headers=auth_headers(viewer_token)).status_code == 403
