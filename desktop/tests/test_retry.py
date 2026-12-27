import json

from fastapi.testclient import TestClient

import core.triage as triage
from server.app import app


def test_broken_reply_is_retried_once(monkeypatch, tmp_path):
    replies = iter(["not json", json.dumps({"severity": "Low", "actions": []})])

    async def chat(*args, **kwargs):
        return next(replies)

    monkeypatch.setattr(triage, "chat", chat)
    monkeypatch.setattr(triage, "DRAFTS", tmp_path)
    with TestClient(app) as client:
        result = client.post("/triage/run", json={"alert": "User reports a slow laptop"}).json()
    assert result["attempts"] == 2
