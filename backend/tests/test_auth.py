from tests.conftest import auth_headers


def test_login_success(client):
    r = client.post("/api/auth/login", data={"username": "admin", "password": "admin123"})
    assert r.status_code == 200 and "access_token" in r.json()


def test_login_wrong_password(client):
    assert client.post("/api/auth/login", data={"username": "admin", "password": "bad"}).status_code == 401


def test_login_unknown_user(client):
    assert client.post("/api/auth/login", data={"username": "ghost", "password": "x"}).status_code == 401


def test_me_requires_token(client):
    assert client.get("/api/auth/me").status_code == 401


def test_me_with_token(client, admin_token):
    r = client.get("/api/auth/me", headers=auth_headers(admin_token))
    assert r.status_code == 200 and r.json() == {"username": "admin", "role": "admin"}


def test_health_is_public(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_login_is_rate_limited(client):
    codes = [client.post("/api/auth/login", data={"username": "admin", "password": "bad"}).status_code
             for _ in range(12)]
    assert 429 in codes
