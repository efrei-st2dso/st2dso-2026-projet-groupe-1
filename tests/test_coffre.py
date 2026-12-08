import io
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.response import StreamingBody
from fastapi.testclient import TestClient

from portelune import auth, purge
from portelune.app import app, storage
from portelune.storage import Storage

ORIGIN = "https://coffre.example.test"
CASE_PATH = "/api/cases"
PDF = b"%PDF-1.7\ncontenu fictif"


class FakeStorage:
    bucket = "test"

    def __init__(self):
        self.items = {}
        self.objects = {}
        self.s3 = SimpleNamespace(
            put_object=self.put_object,
            get_object=self.get_object,
            delete_object=self.delete_object,
            exceptions=SimpleNamespace(NoSuchKey=KeyError),
        )

    def put_object(self, *, Key, Body, **kwargs):
        self.objects[Key] = Body.read()
        assert kwargs["ServerSideEncryption"] == "AES256"

    def get_object(self, *, Key, **kwargs):
        value = self.objects[Key]
        return {"Body": StreamingBody(io.BytesIO(value), len(value))}

    def delete_object(self, *, Key, **kwargs):
        self.objects.pop(Key, None)

    def get(self, case_id):
        return self.items.get(case_id)

    def list_cases(self, owner):
        return (case for case in self.items.values() if case["owner"] == owner)

    def create(self, case):
        self.items[case["case_id"]] = case

    def attach(self, case_id, token_hash, document):
        case = self.items[case_id]
        if case.get("token_hash") != token_hash:
            return False
        case["documents"].append(document)
        return True

    def decide(self, case_id, owner, decision, now):
        case = self.items[case_id]
        if "decided_at" in case or case["owner"] != owner:
            return False
        case.pop("token_hash")
        case.update(decision=decision, decided_at=now, purge_at=now + 30 * 86400)
        return True


@pytest.fixture
def repo(monkeypatch):
    store = FakeStorage()
    monkeypatch.setenv("SESSION_KEY", "local-test-key")
    monkeypatch.setattr(auth, "settings", lambda: {"origin": ORIGIN})
    monkeypatch.setitem(app.dependency_overrides, storage, lambda: store)
    return store


def client(agent=None):
    cookies = {auth.SESSION: auth.codec(auth.SESSION).dumps(agent)} if agent else None
    return TestClient(app, base_url=ORIGIN, cookies=cookies)


def create_case(agent):
    result = agent.post(CASE_PATH, headers={"Origin": ORIGIN})
    assert result.status_code == 201
    case = result.json()
    assert "token_hash" not in case
    return case["case_id"], case["deposit_path"].split("#")[1]


def upload(candidate, token, body=PDF):
    return candidate.post(
        "/api/deposits",
        headers={"X-Deposit-Token": token, "Content-Type": "application/pdf"},
        content=body,
    )


def test_agent_access_deposit_and_immutable_decision(repo, capsys):
    with client("agent-a") as owner, client("agent-b") as other, client() as candidate:
        assert candidate.post(CASE_PATH, headers={"Origin": ORIGIN}).status_code == 401
        assert owner.post(CASE_PATH).status_code == 403
        case_id, token = create_case(owner)
        path = f"{CASE_PATH}/{case_id}"
        assert upload(candidate, token).status_code == 201
        assert upload(candidate, f"{case_id}.{'x' * 43}").status_code == 404
        assert upload(candidate, token, b"fichier invalide").status_code == 415
        assert other.get(CASE_PATH).json() == []
        document_id = owner.get(path).json()["documents"][0]["id"]
        document_path = f"{path}/documents/{document_id}"
        assert owner.get(document_path).content == PDF
        denied = other.get(document_path)
        assert denied.status_code == 404
        event = json.loads(capsys.readouterr().out)
        assert set(event) == {"event", "operation", "time", "request_id"}
        assert event["event"] == "case_access_denied"
        assert event["request_id"] == denied.headers["x-request-id"]
        assert (
            other.post(
                path + "/decision",
                headers={"Origin": ORIGIN},
                json={"decision": "retenu"},
            ).status_code
            == 404
        )

        decision = owner.post(
            path + "/decision", headers={"Origin": ORIGIN}, json={"decision": "retenu"}
        ).json()
        assert decision["purge_at"] - decision["decided_at"] == 30 * 86400
        assert upload(candidate, token).status_code == 404
        assert (
            owner.post(
                path + "/decision",
                headers={"Origin": ORIGIN},
                json={"decision": "non_retenu"},
            ).status_code
            == 409
        )
        repo.items[case_id]["purge_at"] = 1
        assert owner.get(document_path).status_code == 404


def test_expired_link_and_concurrent_decision(repo):
    with client("agent-a") as owner, client() as candidate:
        case_id, token = create_case(owner)
        expiry = repo.items[case_id]["expires_at"]
        repo.items[case_id]["expires_at"] = 1
        assert upload(candidate, token).status_code == 404
        repo.items[case_id]["expires_at"] = expiry
        repo.attach = lambda *_: False
        assert upload(candidate, token).status_code == 409
        assert not repo.objects


def test_purge_retries_partial_s3_failure(monkeypatch, capsys):
    repo = Storage("cases", "documents")
    table = Mock()
    monkeypatch.setattr(repo, "table", lambda: table)
    monkeypatch.setattr(repo, "due", lambda now: [{"case_id": "test-mode"}])
    s3 = Mock()
    s3.get_bucket_versioning.return_value = {"Status": "Suspended"}
    s3.get_paginator.return_value.paginate.return_value = [
        {
            "Versions": [{"Key": "cases/test-mode/piece-fictive", "VersionId": "v1"}],
            "DeleteMarkers": [
                {"Key": "cases/test-mode/piece-fictive", "VersionId": "v2"}
            ],
        }
    ]
    s3.delete_objects.side_effect = [{"Errors": [{"Code": "InternalError"}]}, {}]
    monkeypatch.setattr(repo, "s3", s3)
    monkeypatch.setattr(purge, "storage", lambda: repo)

    assert purge.main() == 1
    assert "purge_failed" in capsys.readouterr().out
    table.update_item.assert_not_called()
    assert purge.main() == 0
    table.update_item.assert_called_once()
    s3.get_paginator.assert_called_with("list_object_versions")
    s3.get_paginator.return_value.paginate.assert_called_with(
        Bucket="documents", Prefix="cases/test-mode/"
    )
    assert len(s3.delete_objects.call_args.kwargs["Delete"]["Objects"]) == 2
