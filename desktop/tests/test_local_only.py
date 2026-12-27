"""The API must refuse other websites and unknown host names."""
from fastapi.testclient import TestClient

from server.app import app

client = TestClient(app)


def test_foreign_origin_is_blocked():
    reply = client.post("/api/open-path", json={"path": "missing"},
                        headers={"Origin": "https://evil.example"})
    assert reply.status_code == 403


def test_unknown_host_is_blocked():
    assert client.get("/health", headers={"Host": "evil.example"}).status_code == 400


def test_local_origin_is_allowed():
    reply = client.get("/health", headers={"Origin": "http://127.0.0.1:8757"})
    assert reply.status_code == 200

def test_open_path_is_gone():
    assert "/api/open-path" not in app.openapi()["paths"]
