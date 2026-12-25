from tests.conftest import auth_headers

NEW_SITE = {"code": "TN-TST-99", "name": "Site de test", "lat": 36.0, "lng": 10.0}


def _sid(client, token):
    return client.get("/api/sites", headers=auth_headers(token)).json()[0]["id"]


def test_viewer_cannot_create_site(client, viewer_token):
    assert client.post("/api/sites", json=NEW_SITE, headers=auth_headers(viewer_token)).status_code == 403


def test_viewer_cannot_add_attack(client, viewer_token):
    r = client.post(f"/api/sites/{_sid(client, viewer_token)}/attacks",
                    json={"name": "x", "severity": "low"}, headers=auth_headers(viewer_token))
    assert r.status_code == 403


def test_viewer_cannot_add_vulnerability(client, viewer_token):
    r = client.post(f"/api/sites/{_sid(client, viewer_token)}/vulnerabilities",
                    json={"name": "x", "severity": "low"}, headers=auth_headers(viewer_token))
    assert r.status_code == 403


def test_operator_can_create_site_then_duplicate_rejected(client, operator_token):
    assert client.post("/api/sites", json=NEW_SITE, headers=auth_headers(operator_token)).status_code == 201
    assert client.post("/api/sites", json=NEW_SITE, headers=auth_headers(operator_token)).status_code == 409


def test_operator_cannot_manage_users(client, operator_token):
    assert client.get("/api/auth/users", headers=auth_headers(operator_token)).status_code == 403


def test_viewer_cannot_create_api_key(client, viewer_token):
    r = client.post("/api/auth/api-keys", params={"label": "x"}, headers=auth_headers(viewer_token))
    assert r.status_code == 403


def test_admin_creates_user_who_can_login(client, admin_token):
    r = client.post("/api/auth/users", json={"username": "newbie", "password": "pw12345", "role": "viewer"},
                    headers=auth_headers(admin_token))
    assert r.status_code == 201 and r.json()["role"] == "viewer"
    assert client.post("/api/auth/login", data={"username": "newbie", "password": "pw12345"}).status_code == 200


def test_admin_invalid_role_rejected(client, admin_token):
    r = client.post("/api/auth/users", json={"username": "bad", "password": "pw", "role": "superman"},
                    headers=auth_headers(admin_token))
    assert r.status_code == 400


def test_admin_creates_api_key(client, admin_token):
    r = client.post("/api/auth/api-keys", params={"label": "sonde"}, headers=auth_headers(admin_token))
    assert r.status_code == 201 and len(r.json()["key"]) >= 32
