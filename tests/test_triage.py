from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
import pytest

from app import create_app
from replay import event, replay


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / "test.sqlite3")) as client:
        yield client


def send(client, payload):
    response = client.post("/webhook", json=payload)
    assert response.status_code == 201, response.text
    return response.json()["ticket_id"]


def test_concurrent_duplicates_and_conflict(client):
    payload = event(1, "alex", "si-001")
    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(lambda _: client.post("/webhook", json=payload), range(8)))
    assert sorted(result.status_code for result in results) == [200] * 7 + [201]
    assert {result.json()["ticket_id"] for result in results} == {1}
    equivalent = {**payload, "occurred_at": "2026-01-01T14:32:00+05:30"}
    assert client.post("/webhook", json=equivalent).status_code == 200
    assert client.post("/webhook", json={**payload, "subject": "sam"}).status_code == 409
    ticket = client.get("/tickets/1").json()
    assert len(ticket["alerts"]) == len(ticket["audit"]) == 1


def test_grouping_and_route_precedence(client):
    urgent = send(client, event(2, "alex", "si-002", 8))
    assert send(client, event(1, "alex", "si-001")) == urgent
    assert send(client, event(3, "alex", None)) == urgent
    assert send(client, event(4, "alex", "si-001", 15)) != urgent
    assert send(client, {**event(1, "alex", "si-001"), "tenant": "another"}) != urgent
    assert client.get(f"/tickets/{urgent}").json()["route"] == "escalate"


@pytest.mark.parametrize("subject,reference", [(None, "si-005"), ("wrong", "si-005"), ("sam", "unknown"), ("sam", None)])
def test_ambiguous_inputs_do_not_attach_unverified_evidence(client, subject, reference):
    one = send(client, event(1, subject, reference))
    two = send(client, event(2, subject, reference))
    if subject is None:
        assert one != two
    ticket = client.get(f"/tickets/{one}").json()
    assert ticket["route"] == "needs_context"
    assert ticket["alerts"][0]["evidence"] == []
    assert "sign_in" in ticket["alerts"][0]["missing_fields"]


def test_partial_lookup_failure(client):
    ticket_id = send(client, event(1, "jo", "si-006"))
    assessment = client.get(f"/tickets/{ticket_id}").json()["alerts"][0]
    assert assessment["route"] == "needs_context"
    assert assessment["missing_fields"] == ["device"]
    assert "device lookup unavailable" in assessment["rationale"]
    assert {item["id"] for item in assessment["evidence"]} == {"sign_in:si-006", "mfa:si-006"}


def test_analyst_actions_and_reopen(client):
    payload = event(1, "alex", "si-001")
    ticket_id = send(client, payload)
    url = f"/tickets/{ticket_id}/actions"
    assert client.post(url, json={"analyst": "analyst", "action": "close", "reason": " "}).status_code == 422
    for action, state in [("acknowledge", "acknowledged"), ("escalate", "escalated"), ("close", "closed")]:
        response = client.post(url, json={"analyst": "analyst", "action": action, "reason": f"Test {action}"})
        assert response.status_code == 200
        assert response.json()["status"] == state
        assert response.json()["route"] == "review"
    assert client.post(url, json={"analyst": "analyst", "action": "close", "reason": "again"}).status_code == 409
    assert client.post("/webhook", json=payload).status_code == 200
    assert client.get(f"/tickets/{ticket_id}").json()["status"] == "closed"
    assert send(client, event(2, "alex", "si-002")) == ticket_id
    ticket = client.get(f"/tickets/{ticket_id}").json()
    assert ticket["status"] == "open"
    assert [entry["action"] for entry in ticket["audit"]] == [
        "alert_received", "acknowledge", "escalate", "close", "reopened", "alert_received",
    ]
    assert ticket["audit"][2]["actor"] == "analyst"
    assert ticket["audit"][2]["reason"] == "Test escalate"


def test_input_validation_and_inbox_escaping(client):
    invalid = {**event(1, "sam", None), "occurred_at": "2026-01-01T09:02:00"}
    assert client.post("/webhook", json=invalid).status_code == 422
    send(client, event(2, "<script>alert(1)</script>", None))
    html = client.get("/").text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html


def test_replay_counts(client):
    results = replay(client)
    assert results["deliveries"] == 12
    assert results["duplicates"] == 2
    assert results["new_alerts"] == 10
    assert results["tickets_touched"] == 8
    assert results["routes"] == {"escalate": 1, "review": 2, "needs_context": 5}
    second = replay(client)
    assert second["duplicates"] == 12
    assert second["new_alerts"] == 0


def test_persistence_across_app_instances(tmp_path):
    db_path = tmp_path / "persistent.sqlite3"
    with TestClient(create_app(db_path)) as first:
        ticket_id = send(first, event(1, "lee", "si-004"))
    with TestClient(create_app(db_path)) as second:
        assert second.get(f"/tickets/{ticket_id}").json()["subject"] == "lee"


def test_inbox_guidance_and_handoff(client):
    replay(client)
    html = client.get("/").text
    assert "Escalation recommended" in html
    assert "Check device posture in the authorized device records." in html
    assert "device lookup unavailable" in html
    assert "mfa:si-002: denied" in html
    assert 'data-search="1 alex demo' in html
    assert "Copy handoff" in html
    assert client.get("/static/inbox.css").status_code == 200
    assert client.get("/static/inbox.js").status_code == 200


def test_assignment_response_target_and_closure(client):
    ticket_id = send(client, event(2, "alex", "si-002"))
    base = f"/tickets/{ticket_id}"
    ticket = client.post(base + "/assignment", json={"analyst": "lead", "owner": "analyst"}).json()
    assert ticket["owner"] == "analyst"
    assert ticket["first_response_at"] is None
    assert ticket["audit"][-1]["action"] == "assignment"
    assert ticket["response_due_at"] > ticket["opened_at"]
    decision = {"analyst": "analyst", "action": "close", "reason": "Verified expected activity",
                "closure_category": "expected_activity"}
    closed = client.post(base + "/actions", json=decision).json()
    assert closed["first_response_at"] == closed["audit"][-1]["at"]
    assert closed["audit"][-1]["category"] == "expected_activity"
    assert "Expected activity: 1" in client.get("/").text


def test_advisory_sync_deduplicates_and_preserves_previous_data(client, monkeypatch):
    monkeypatch.setattr("app.fetch_advisories", lambda: [("CVE-2026-1234", "Demo", "Vendor", "Product", "2026-01-01")])
    for _ in range(2):
        assert client.post("/advisories/sync").json() == {"imported": 1, "ok": True}

    def unavailable():
        raise ValueError("Unavailable")

    monkeypatch.setattr("app.fetch_advisories", unavailable)
    assert client.post("/advisories/sync").json()["ok"] is False
    advisories = client.get("/advisories").json()
    assert len(advisories["items"]) == 1
    assert advisories["status"]["error"]
    assert client.get("/tickets").json() == []
