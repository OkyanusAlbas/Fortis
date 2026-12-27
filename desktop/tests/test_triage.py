import json

from fastapi.testclient import TestClient

import core.triage as triage
from server.app import app

ALERT = "40 failed logins for admin from 203.0.113.9"
DRAFT = {"severity": "High", "summary": "Possible brute force", "escalate_to": "L2 analyst",
         "actions": [{"text": "Block the source", "cites": ["A1", "Z9"]},
                     {"text": "Reset the password", "cites": []}]}


def fake_model(reply):
    async def chat(*args, **kwargs):
        return reply
    return chat


def test_invented_and_missing_citations_are_reported(monkeypatch, tmp_path):
    monkeypatch.setattr(triage, "chat", fake_model(json.dumps(DRAFT)))
    monkeypatch.setattr(triage, "DRAFTS", tmp_path)
    with TestClient(app) as client:
        result = client.post("/triage/run", json={"alert": ALERT}).json()
        assert result["checks"]["unknown_citations"] == ["Z9"]
        assert result["checks"]["uncited_actions"] == 1
        assert result["checks"]["citation_validity"] == 0.5
        assert result["decision"] is None
        saved = client.post(f"/triage/{result['id']}/decision",
                            json={"approved": False, "note": "bad citation"})
        assert saved.json()["approved"] is False


def test_unusable_model_reply_is_an_error(monkeypatch, tmp_path):
    monkeypatch.setattr(triage, "chat", fake_model("not json"))
    monkeypatch.setattr(triage, "DRAFTS", tmp_path)
    with TestClient(app) as client:
        assert client.post("/triage/run", json={"alert": ALERT}).status_code == 502
