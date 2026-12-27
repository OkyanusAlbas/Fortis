"""Uploads: only listed types are accepted, and rejected files are not kept."""
import os

from fastapi.testclient import TestClient

from core.config import settings
from server.app import app


def upload(client, name, content):
    engagement = client.post("/engagements", json={
        "client_name": "Test", "engagement_name": "Uploads"}).json()
    engagement_id = engagement.get("engagement_id") or engagement["id"]
    before = set(os.listdir(settings.upload_dir))
    reply = client.post("/upload", data={"engagement_id": engagement_id},
                        files={"file": (name, content)})
    return reply.status_code, set(os.listdir(settings.upload_dir)) - before


def test_unlisted_type_is_refused_and_not_saved():
    with TestClient(app) as client:
        assert upload(client, "x.bat", b"echo hi") == (400, set())


def test_broken_file_is_not_kept():
    with TestClient(app) as client:
        assert upload(client, "broken.docx", b"not a real document") == (400, set())


def test_text_file_is_accepted():
    with TestClient(app) as client:
        status, saved = upload(client, "notes.txt", b"password=hunter2")
        assert status == 200 and len(saved) == 1
