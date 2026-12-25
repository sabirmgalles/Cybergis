from tests.conftest import auth_headers


def test_list_sites_requires_auth(client):
    assert client.get("/api/sites").status_code == 401


def test_list_sites(client, viewer_token):
    r = client.get("/api/sites", headers=auth_headers(viewer_token))
    assert r.status_code == 200 and len(r.json()) >= 8
    assert "TN-SFX-03" in {s["code"] for s in r.json()}


def test_filter_by_status(client, viewer_token):
    r = client.get("/api/sites", params={"status": "under_attack"}, headers=auth_headers(viewer_token))
    assert r.status_code == 200 and r.json()
    assert all(s["status"] == "under_attack" for s in r.json())


def test_search_by_name(client, viewer_token):
    r = client.get("/api/sites", params={"q": "sfax"}, headers=auth_headers(viewer_token))
    assert len(r.json()) == 1


def test_detail_has_vulns_attacks_ai(client, viewer_token):
    sid = client.get("/api/sites", params={"q": "TN-SFX-03"}, headers=auth_headers(viewer_token)).json()[0]["id"]
    b = client.get(f"/api/sites/{sid}", headers=auth_headers(viewer_token)).json()
    assert b["vulnerabilities"] and b["attacks"] and b["ai_prediction"]
    assert 0 <= b["risk_score"] <= 100


def test_detail_not_found(client, viewer_token):
    assert client.get("/api/sites/nope", headers=auth_headers(viewer_token)).status_code == 404


def test_fleet_stats(client, viewer_token):
    b = client.get("/api/stats", headers=auth_headers(viewer_token)).json()
    assert b["total"] >= 8
    assert b["secure"] + b["suspicious"] + b["under_attack"] + b["offline"] == b["total"]


def test_high_severity_attack_raises_risk(client, operator_token):
    sid = client.get("/api/sites", params={"q": "TN-BIZ-06"}, headers=auth_headers(operator_token)).json()[0]["id"]
    before = client.get(f"/api/sites/{sid}", headers=auth_headers(operator_token)).json()
    r = client.post(f"/api/sites/{sid}/attacks", json={"name": "Ransomware", "severity": "high"},
                    headers=auth_headers(operator_token))
    assert r.status_code == 200
    after = r.json()
    assert after["status"] == "under_attack" and after["risk_score"] > before["risk_score"]


def test_pdf_report_download(client, viewer_token):
    sid = client.get("/api/sites", params={"q": "TN-SFX-03"}, headers=auth_headers(viewer_token)).json()[0]["id"]
    r = client.get(f"/api/sites/{sid}/report.pdf", headers=auth_headers(viewer_token))
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF") and len(r.content) > 1500


def test_pdf_report_requires_auth(client):
    assert client.get("/api/sites/x/report.pdf").status_code == 401


def test_frontend_is_served(client):
    r = client.get("/")
    assert r.status_code == 200 and "CyberGIS Telecom" in r.text
