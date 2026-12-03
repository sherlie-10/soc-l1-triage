"""Replay a fixed synthetic batch over HTTP or against a temporary local app."""
import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

import httpx
from fastapi.testclient import TestClient

from app import create_app


def event(number, subject, reference, minute=2):
    return {
        "tenant": "demo", "event_id": f"evt-{number:03}",
        "occurred_at": f"2026-01-01T09:{minute:02}:00Z",
        "subject": subject, "sign_in_ref": reference,
    }


def sample_events():
    initial = event(1, "alex", "si-001")
    return [
        initial, initial, event(2, "alex", "si-002", 8),
        event(3, "sam", "si-003"), event(4, "lee", "si-004"),
        event(5, None, "si-005"), event(6, "jo", "si-006"),
        event(7, "pat", None), event(8, "alex", "si-001", 16),
        event(9, "other", "si-004"), event(10, "sam", "unknown"),
        event(2, "alex", "si-002", 8),
    ]


def replay(client):
    codes, ticket_ids = Counter(), set()
    start = perf_counter()
    for payload in sample_events():
        response = client.post("/webhook", json=payload)
        response.raise_for_status()
        codes[response.status_code] += 1
        ticket_ids.add(response.json()["ticket_id"])
    elapsed_ms = round((perf_counter() - start) * 1000, 2)
    tickets = []
    for ticket_id in sorted(ticket_ids):
        response = client.get(f"/tickets/{ticket_id}")
        response.raise_for_status()
        tickets.append(response.json())
    return {
        "deliveries": sum(codes.values()),
        "new_alerts": codes[201],
        "duplicates": codes[200],
        "tickets_touched": len(tickets),
        "routes": dict(Counter(ticket["route"] for ticket in tickets)),
        "ingestion_ms": elapsed_ms,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Base URL of a running local inbox")
    args = parser.parse_args()
    if args.url:
        with httpx.Client(base_url=args.url) as client:
            results = replay(client)
    else:
        with TemporaryDirectory() as directory:
            with TestClient(create_app(Path(directory) / "demo.sqlite3")) as client:
                results = replay(client)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
