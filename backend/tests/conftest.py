import os

TEST_DB_PATH = os.path.join(os.path.dirname(__file__), "test.db")

# A definir AVANT tout import de app.* (database.py lit l'env a l'import)
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH}"
os.environ["SECRET_KEY"] = "test-secret-key"
os.environ["SEED_ADMIN_USERNAME"] = "admin"
os.environ["SEED_ADMIN_PASSWORD"] = "admin123"
os.environ["SIMULATE_LIVE_FEED"] = "false"
os.environ["CORS_ORIGINS"] = "*"
os.environ["RISK_MODEL_PATH"] = os.path.join(os.path.dirname(__file__), "test_model.joblib")

import pytest
from fastapi.testclient import TestClient

from app import seed
from app.database import Base, engine
from app.main import app
from app.rate_limit import limiter


@pytest.fixture(scope="session", autouse=True)
def _prepare_database():
    for p in (TEST_DB_PATH, os.environ["RISK_MODEL_PATH"]):
        if os.path.exists(p):
            os.remove(p)
    Base.metadata.create_all(bind=engine)
    seed.run()
    yield
    for p in (TEST_DB_PATH, os.environ["RISK_MODEL_PATH"]):
        if os.path.exists(p):
            os.remove(p)


@pytest.fixture(autouse=True)
def _reset_rate_limit():
    limiter.reset()
    yield


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


def _login(client, username, password):
    r = client.post("/api/auth/login", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture(scope="session")
def admin_token(client):
    return _login(client, "admin", "admin123")


@pytest.fixture(scope="session")
def operator_token(client):
    return _login(client, "operator", "operator123")


@pytest.fixture(scope="session")
def viewer_token(client):
    return _login(client, "viewer", "viewer123")


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}
