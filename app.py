"""Local FastAPI inbox and SQLite-backed triage."""
import asyncio
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Annotated, Literal, Optional

import httpx

from advisories import fetch_advisories
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AwareDatetime, BaseModel, ConfigDict, StringConstraints

from enrichment import ROUTES, assess
from inbox import render_inbox

Identifier = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Action = Literal["acknowledge", "escalate", "close"]
WINDOW_SECONDS = 900
TRANSITIONS = {
    "open": {"acknowledge": "acknowledged", "escalate": "escalated", "close": "closed"},
    "acknowledged": {"escalate": "escalated", "close": "closed"},
    "escalated": {"close": "closed"},
    "closed": {},
}
RESPONSE_MINUTES = {"escalate": 15, "needs_context": 60, "review": 240}
CLOSURE_LABELS = {
    "expected_activity": "Expected activity", "escalated_to_l2": "Transferred to L2",
    "insufficient_evidence": "Insufficient evidence", "other": "Other",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS assignments (
    ticket_id INTEGER PRIMARY KEY REFERENCES tickets(id), owner TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS closures (
    audit_id INTEGER PRIMARY KEY REFERENCES audit(id), category TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS advisories (
    cve TEXT PRIMARY KEY, title TEXT NOT NULL, vendor TEXT NOT NULL,
    product TEXT NOT NULL, added TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feed_status (
    id INTEGER PRIMARY KEY CHECK(id = 1), attempted TEXT NOT NULL, error TEXT
);
CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY, group_key TEXT NOT NULL UNIQUE, status TEXT NOT NULL,
    tenant TEXT NOT NULL, subject TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    tenant TEXT NOT NULL, event_id TEXT NOT NULL, ticket_id INTEGER NOT NULL REFERENCES tickets(id),
    payload TEXT NOT NULL, assessment TEXT NOT NULL, PRIMARY KEY (tenant, event_id)
);
CREATE INDEX IF NOT EXISTS alerts_ticket ON alerts(ticket_id);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, ticket_id INTEGER NOT NULL REFERENCES tickets(id),
    at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_ticket ON audit(ticket_id);
"""


class Alert(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant: Identifier
    event_id: Identifier
    occurred_at: AwareDatetime
    subject: Optional[Identifier] = None
    sign_in_ref: Optional[Identifier] = None


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analyst: Identifier
    action: Action
    reason: Reason
    closure_category: Optional[Literal["expected_activity", "escalated_to_l2", "insufficient_evidence", "other"]] = None


class Assignment(BaseModel):
    analyst: Identifier
    owner: Optional[Identifier] = None


@contextmanager
def connect(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    try:
        with db:
            yield db
    finally:
        db.close()


def log(db, ticket_id, actor, action, reason):
    return db.execute(
        "INSERT INTO audit(ticket_id, at, actor, action, reason) VALUES (?, ?, ?, ?, ?)",
        (ticket_id, datetime.now(timezone.utc).isoformat(), actor, action, reason),
    ).lastrowid


def ticket_detail(db, ticket_id):
    row = db.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Ticket not found")
    alerts = [
        {"alert": json.loads(item["payload"]), **json.loads(item["assessment"])}
        for item in db.execute(
            "SELECT payload, assessment FROM alerts WHERE ticket_id = ? ORDER BY rowid",
            (ticket_id,),
        )
    ]
    audit = [dict(item) for item in db.execute(
        """SELECT at, actor, action, reason, category FROM audit
           LEFT JOIN closures ON closures.audit_id = audit.id
           WHERE ticket_id = ? ORDER BY audit.id""", (ticket_id,),
    )]
    assignment = db.execute("SELECT owner FROM assignments WHERE ticket_id = ?", (ticket_id,)).fetchone()
    route = max((alert["route"] for alert in alerts), key=ROUTES.index)
    cycle = max((i for i, item in enumerate(audit) if item["action"] == "reopened"), default=0)
    opened = datetime.fromisoformat(audit[cycle]["at"])
    responded = next((item["at"] for item in audit[cycle:] if item["action"] in TRANSITIONS["open"]), None)
    due = opened + timedelta(minutes=RESPONSE_MINUTES[route])
    return {
        "owner": assignment["owner"] if assignment else None,
        "opened_at": opened.isoformat(), "response_due_at": due.isoformat(),
        "first_response_at": responded,
        "id": row["id"], "tenant": row["tenant"], "subject": row["subject"],
        "status": row["status"],
        "route": route, "alerts": alerts, "audit": audit,
    }


def sync_feed(path):
    try:
        rows = fetch_advisories()
    except (httpx.HTTPError, ValueError):
        rows = None
    with connect(path) as db:
        if rows:
            db.executemany("INSERT OR REPLACE INTO advisories VALUES (?, ?, ?, ?, ?)", rows)
        db.execute(
            "INSERT OR REPLACE INTO feed_status VALUES (1, ?, ?)",
            (datetime.now(timezone.utc).isoformat(), None if rows else "Catalog unavailable. Saved advisories remain visible."),
        )
    return {"imported": len(rows or []), "ok": bool(rows)}


async def poll_feed(path, interval):
    while True:
        await asyncio.to_thread(sync_feed, path)
        await asyncio.sleep(interval)



def create_app(db_path=None, feed_interval=0):
    path = Path(db_path or os.getenv("SOC_DB", "triage.sqlite3"))

    @asynccontextmanager
    async def lifespan(_app):
        with connect(path) as db:
            db.executescript(SCHEMA)
        worker = asyncio.create_task(poll_feed(path, feed_interval)) if feed_interval else None
        try:
            yield
        finally:
            if worker:
                worker.cancel()
                await asyncio.gather(worker, return_exceptions=True)

    app = FastAPI(title="SOC L1 Triage", lifespan=lifespan)

    @app.post("/webhook", status_code=201)
    def ingest(alert: Alert, response: Response):
        occurred_at = alert.occurred_at.astimezone(timezone.utc)
        payload = alert.model_dump(mode="json")
        payload["occurred_at"] = occurred_at.isoformat()
        serialized = json.dumps(payload, sort_keys=True)
        identifier = (alert.tenant, alert.event_id)
        with connect(path) as db:
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute(
                "SELECT ticket_id, payload FROM alerts WHERE tenant = ? AND event_id = ?",
                identifier,
            ).fetchone()
            if previous:
                if previous["payload"] != serialized:
                    raise HTTPException(409, "Event ID already used for a different payload")
                response.status_code = 200
                return {"ticket_id": previous["ticket_id"], "duplicate": True}

            group_key = json.dumps([
                alert.tenant, alert.subject,
                int(occurred_at.timestamp() // WINDOW_SECONDS) if alert.subject else alert.event_id,
            ])
            ticket = db.execute(
                "SELECT id, status FROM tickets WHERE group_key = ?", (group_key,)
            ).fetchone()
            if ticket is None:
                ticket_id = db.execute(
                    "INSERT INTO tickets(group_key, status, tenant, subject) VALUES (?, ?, ?, ?)",
                    (group_key, "open", alert.tenant, alert.subject),
                ).lastrowid
            else:
                ticket_id = ticket["id"]
                if ticket["status"] == "closed":
                    db.execute("UPDATE tickets SET status = 'open' WHERE id = ?", (ticket_id,))
                    log(db, ticket_id, "system", "reopened", f"New alert {alert.event_id}")
            assessment = assess(alert.tenant, alert.subject, alert.sign_in_ref)
            db.execute(
                "INSERT INTO alerts VALUES (?, ?, ?, ?, ?)",
                (*identifier, ticket_id, serialized, json.dumps(assessment)),
            )
            log(db, ticket_id, "system", "alert_received", alert.event_id)
            return {"ticket_id": ticket_id, "duplicate": False}

    def list_tickets():
        with connect(path) as db:
            db.execute("BEGIN")
            ids = db.execute("SELECT id FROM tickets ORDER BY id DESC").fetchall()
            tickets = [ticket_detail(db, row["id"]) for row in ids]
        return sorted(tickets, key=lambda t: (t["status"] != "closed", ROUTES.index(t["route"])), reverse=True)

    app.get("/tickets")(list_tickets)

    @app.get("/tickets/{ticket_id}")
    def get_ticket(ticket_id: int):
        with connect(path) as db:
            db.execute("BEGIN")
            return ticket_detail(db, ticket_id)

    @app.post("/tickets/{ticket_id}/actions")
    def act(ticket_id: int, decision: Decision, request: Request):
        if request.headers.get("sec-fetch-site") == "cross-site":
            raise HTTPException(403, "Cross-site action denied")
        with connect(path) as db:
            db.execute("BEGIN IMMEDIATE")
            ticket = ticket_detail(db, ticket_id)
            next_status = TRANSITIONS[ticket["status"]].get(decision.action)
            if not next_status:
                raise HTTPException(409, "Action unavailable for current ticket status")
            db.execute("UPDATE tickets SET status = ? WHERE id = ?", (next_status, ticket_id))
            audit_id = log(db, ticket_id, decision.analyst, decision.action, decision.reason)
            if decision.action == "close":
                db.execute("INSERT INTO closures VALUES (?, ?)", (audit_id, decision.closure_category or "other"))
            return ticket_detail(db, ticket_id)

    @app.post("/tickets/{ticket_id}/assignment")
    def assign(ticket_id: int, assignment: Assignment, request: Request):
        if request.headers.get("sec-fetch-site") == "cross-site":
            raise HTTPException(403, "Cross-site action denied")
        with connect(path) as db:
            db.execute("BEGIN IMMEDIATE")
            ticket = ticket_detail(db, ticket_id)
            if ticket["status"] == "closed":
                raise HTTPException(409, "Reopen the ticket before assigning it")
            if ticket["owner"] != assignment.owner:
                if assignment.owner:
                    db.execute("INSERT OR REPLACE INTO assignments VALUES (?, ?)", (ticket_id, assignment.owner))
                else:
                    db.execute("DELETE FROM assignments WHERE ticket_id = ?", (ticket_id,))
                log(db, ticket_id, assignment.analyst, "assignment", assignment.owner or "Unassigned")
            return ticket_detail(db, ticket_id)

    @app.post("/advisories/sync")
    def refresh_advisories(request: Request):
        if request.headers.get("sec-fetch-site") == "cross-site":
            raise HTTPException(403, "Cross-site action denied")
        return sync_feed(path)

    @app.get("/advisories")
    def advisories():
        with connect(path) as db:
            rows = db.execute("SELECT * FROM advisories ORDER BY added DESC, cve DESC LIMIT 25")
            status = db.execute("SELECT attempted, error FROM feed_status WHERE id = 1").fetchone()
            return {"items": [dict(row) for row in rows], "status": dict(status) if status else None}

    app.mount("/static", StaticFiles(directory=Path(__file__).with_name("static")), name="static")

    @app.get("/", response_class=HTMLResponse)
    def inbox():
        return render_inbox(list_tickets(), TRANSITIONS, CLOSURE_LABELS, advisories())

    return app


app = create_app(feed_interval=int(os.getenv("SOC_FEED_INTERVAL", "0")))
