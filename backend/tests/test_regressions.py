import pytest
from starlette.websockets import WebSocketDisconnect


def test_ws_refuse_token_invalide(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/live?token=faux") as ws:
            ws.receive_text()


def test_severity_invalide_refusee(client, admin_token):
    h = {"Authorization": f"Bearer {admin_token}"}
    site_id = client.get("/api/sites", headers=h).json()[0]["id"]
    for route in ("vulnerabilities", "attacks"):
        r = client.post(f"/api/sites/{site_id}/{route}", json={"name": "x", "severity": "critical"}, headers=h)
        assert r.status_code == 422
    assert client.get(f"/api/sites/{site_id}", headers=h).status_code == 200
