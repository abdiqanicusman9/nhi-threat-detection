"""The web service, on SQLite and, when TEST_DATABASE_URL is set, on PostgreSQL as well."""
import json
import os

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from nhi import api  # noqa: E402
from nhi.db import Base, Store  # noqa: E402
from nhi.simulate import Simulator  # noqa: E402

TOKEN = "test-token-for-the-suite-only"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
AGENT = "arn:aws:iam::111122223333:role/support-agent"
URLS = ["sqlite", *([os.environ["TEST_DATABASE_URL"]] if os.environ.get("TEST_DATABASE_URL") else [])]


@pytest.fixture(scope="module")
def exports(tmp_path_factory):
    return {p.name: p.read_bytes() for p in sorted(Simulator(11).run().write(tmp_path_factory.mktemp("logs")).iterdir())}


@pytest.fixture(scope="module", params=URLS, ids=lambda u: u.split(":")[0])
def client(request, tmp_path_factory):
    store = Store(request.param if request.param != "sqlite" else f"sqlite:///{tmp_path_factory.mktemp('db') / 'test.db'}")
    Base.metadata.drop_all(store.engine)
    Base.metadata.create_all(store.engine)
    with TestClient(api.create_app(store, TOKEN)) as c:
        c.store = store
        yield c
    store.engine.dispose()


@pytest.fixture(scope="module")
def loaded(client, exports):
    for name, body in exports.items():
        assert client.post(f"/api/files/{name}", content=body, headers=AUTH).status_code == 202
    client.first = client.post("/api/analyse", headers=AUTH).json()
    return client


def test_needs_a_token(client):
    assert client.get("/health").json()["status"] == "ok"
    for path in ("/", "/api/identities", "/api/identity?id=x", "/identity?id=x"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer wrong"}).status_code == 401
    for path in ("/docs", "/openapi.json", "/redoc"):
        assert client.get(path).status_code == 404


def test_browser_login_can_read_but_not_write(client):
    login = ("anyone", TOKEN)
    assert client.get("/", auth=login).status_code == 200
    assert client.post("/api/analyse", auth=login).status_code == 401
    assert client.post("/api/files/x.json", content=b"{}", auth=login).status_code == 401


def test_refuses_to_start_without_a_real_token(monkeypatch):
    monkeypatch.delenv("NHI_API_TOKEN", raising=False)
    for token in (None, "short"):
        with pytest.raises(RuntimeError):
            api.create_app(None, token)


def test_scores_match_the_command_line(loaded):
    assert loaded.first["identities"] == 30 and loaded.first["events"] == 14641
    assert "support-agent" in loaded.first["investigate"] and "Planwise" not in loaded.first["investigate"]


def test_lists_and_filters(loaded):
    everything = loaded.get("/api/identities", headers=AUTH).json()
    marked = loaded.get("/api/identities?investigate=true", headers=AUTH).json()
    assert len(everything) == 30 and {d["name"] for d in marked} == set(loaded.first["investigate"])
    assert all(d["score"] >= 70 for d in loaded.get("/api/identities?min_score=70", headers=AUTH).json())
    assert loaded.get("/api/identities?min_score=900", headers=AUTH).status_code == 422


def test_investigation_pages(loaded):
    d = loaded.get("/api/identity", params={"id": AGENT}, headers=AUTH).json()
    assert d["kind"] == "AI agent" and d["investigate"] and d["history"][0]["score"] == d["score"]
    page = loaded.get("/identity", params={"id": AGENT}, headers=AUTH)
    assert "Where the score comes from" in page.text and page.headers["x-frame-options"] == "DENY"
    assert loaded.get("/api/identity/report.md", params={"id": AGENT}, headers=AUTH).text.startswith("# support-agent")
    assert "/identity?id=arn%3Aaws" in loaded.get("/", headers=AUTH).text
    assert loaded.get("/api/identity", params={"id": "nope"}, headers=AUTH).status_code == 404


def test_decisions_survive_a_new_analysis_and_loading_twice_changes_nothing(loaded, exports):
    finding = loaded.get("/api/identity", params={"id": AGENT}, headers=AUTH).json()["findings"][0]
    body = {"fingerprint": finding["fingerprint"], "status": "confirmed", "note": "Prompt injection in ticket 4411"}
    assert loaded.post("/api/decisions", json=body, headers=AUTH).status_code == 200
    assert loaded.post("/api/decisions", json={**body, "fingerprint": "x"}, headers=AUTH).status_code == 404
    assert loaded.post("/api/decisions", json={**body, "status": "whatever"}, headers=AUTH).status_code == 422
    for name, content in exports.items():
        loaded.post(f"/api/files/{name}", content=content, headers=AUTH)
    again = loaded.post("/api/analyse", headers=AUTH).json()
    assert {**again, "added": 0} == {**loaded.first, "added": 0}
    d = loaded.get("/api/identity", params={"id": AGENT}, headers=AUTH).json()
    assert (d["findings"][0]["status"], d["findings"][0]["note"]) == ("confirmed", "Prompt injection in ticket 4411") and len(d["history"]) == 2


def test_later_upload_with_only_logs_knows_who_is_who(loaded):
    who = {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ingrid.berg", "userName": "ingrid.berg"}
    role = {"type": "AssumedRole", "sessionContext": {"sessionIssuer": {"arn": AGENT, "userName": "support-agent"}}}
    base = {"eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "eventTime": "2026-11-13T09:00:00Z", "sourceIPAddress": "203.0.113.3"}
    # A null character is valid JSON, and PostgreSQL refuses to store it.
    logs = {"Records": [{**base, "eventID": "late1", "userIdentity": who}, {**base, "eventID": "late2", "userIdentity": role, "userAgent": "odd\x00agent"}]}
    loaded.post("/api/files/late.json", content=json.dumps(logs), headers=AUTH)
    assert loaded.post("/api/analyse", headers=AUTH).json()["identities"] == 30
    assert loaded.get("/api/identity", params={"id": AGENT}, headers=AUTH).json()["kind"] == "AI agent"


def test_too_large(client, monkeypatch):
    monkeypatch.setattr(api, "MAX_UPLOAD", 10)
    assert client.post("/api/files/big.json", content=b"x" * 11, headers=AUTH).status_code == 413
