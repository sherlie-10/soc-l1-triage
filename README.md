# SOC L1 Triage

[User manual (PDF)](docs/SOC-L1-User-Manual.pdf) · [Read the manual on GitHub](docs/USER-MANUAL.md)

A local portfolio project that turns suspicious sign-in alerts into investigation tickets. FastAPI receives alerts and serves the analyst inbox. SQLite stores alerts, evidence snapshots and the audit trail. Internal sign-in and enrichment records are synthetic. The optional advisory feed uses public CISA data. No model credentials are required.

## Setup

Use Python 3.11 or later for a new installation. Clone the repository and run these commands from the project folder. On Windows PowerShell, activate the environment with `.venv\Scripts\Activate.ps1`.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
```

## Demo

Run a self-contained replay with a temporary database.

```sh
python replay.py
```

To populate the browser inbox, start the server in one terminal and run the replay in another with the same virtual environment active.

```sh
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

```sh
python replay.py --url http://127.0.0.1:8000
```

Open [the inbox](http://127.0.0.1:8000/) and inspect Alex's escalation ticket. Expand **Evidence and audit trail** to see the successful sign-in, unmanaged device, denied MFA, and their evidence IDs. Enter an analyst name, choose **acknowledge**, **escalate**, or **close**, and save a reason. Open Jo's ticket to see how a device lookup failure stays visible alongside the available sign-in and MFA evidence.

The server uses `triage.sqlite3` by default. Set `SOC_DB` to a new file path before starting it to get a fresh inbox. Keep the server on loopback. The local demo trusts supplied analyst names and has no authentication.

## Webhook and tickets

| Request | Behavior |
| --- | --- |
| `POST /webhook` | Returns a ticket ID and duplicate flag. Uses 201 for accepted alerts, 200 for exact retries and 409 for an event ID reused with a different payload. |
| `GET /tickets` | Lists active tickets first, ordered by routing priority, then newest ticket ID. |
| `GET /tickets/{id}` | Shows alert assessments, evidence IDs and values, missing fields, and audit entries. |
| `POST /tickets/{id}/actions` | Takes `analyst`, `action`, and `reason`. Returns the updated ticket. An unavailable transition returns 409. |

Example webhook body. The timestamp requires a timezone. The subject and sign-in reference may be omitted or null. Unknown fields and malformed input return 422.

```json
{
  "tenant": "demo",
  "event_id": "evt-example",
  "occurred_at": "2026-01-01T09:02:00Z",
  "subject": "alex",
  "sign_in_ref": "si-001"
}
```

## Low-level design

1. **Deduplicate.** The `alerts` primary key is `(tenant, event_id)`. The webhook normalizes timestamps to UTC and compares the stored canonical payload on retries. An exact retry produces no new audit entry or state change.
2. **Group.** The `tickets` table enforces a unique group key. Known subjects group by exact tenant and subject within fixed 15-minute UTC event-time windows. Delivery order does not change membership. Missing subjects get event-specific tickets. A new alert in a closed group reopens the ticket and records the reason.
3. **Enrich.** The local read-only fixture tables index records by sign-in reference. Device and MFA records attach only after the sign-in record matches the alert tenant and subject. Missing records, identity mismatches, and simulated lookup failures leave the affected evidence fields missing. Each accepted alert stores its evidence snapshot and routing rationale.
4. **Route.** Apply the first matching rule in the table below. The ticket displays the highest priority across its stored alerts. Routing is independent of analyst status.
5. **Record decisions.** An open ticket can be acknowledged, escalated, or closed. An acknowledged ticket can be escalated or closed. An escalated ticket can be closed. Every accepted action records the analyst, UTC timestamp, action, and reason in `audit`. SQLite write transactions serialize concurrent retries and commit ticket, alert, and audit changes together.

| Priority | Condition | Route |
| --- | --- | --- |
| Highest | Successful sign-in plus an unmanaged device or denied MFA | `escalate` |
| Next | Required context is missing | `needs_context` |
| Default | Available context meets neither condition | `review` |

The inbox renders full ticket details from SQLite. Each lookup is in-process and each replay request is sequential. The MVP uses fixed grouping and snapshots evidence at ingestion. It has no background re-enrichment or external ticketing integration.

## Measured replay results

One fresh-database run submitted 12 webhook deliveries through FastAPI's in-process test client and persisted 10 alerts across 8 tickets. The two remaining deliveries were duplicates. It took **22.09 ms** to submit the 12 requests and receive their responses on the local test run. That time excludes startup, ticket reads, and network transport.

| Ticket route | Count |
| --- | ---: |
| `escalate` | 1 |
| `needs_context` | 5 |
| `review` | 2 |

The automated suite passed all 11 cases, including concurrent duplicate delivery, tenant and window boundaries, ambiguous evidence, partial lookup failure, action auditing, database persistence, and a second replay that added zero alerts. Verification used the locally installed Python 3.9 environment with FastAPI 0.128.8, HTTPX 0.28.1, and pytest 7.1.2.

## Using the L1 queue

Use the queue totals to see active tickets, escalation recommendations and missing context. Search by account, ticket, alert or evidence ID, or narrow the queue by route and analyst status. Each ticket suggests checks based on its route and missing fields. The evidence panel shows what was found, which rule fired and what still needs verification. The editable handoff draft gathers the evidence IDs, values, rationale and gaps for an analyst to review before sharing. Copying a draft does not update the ticket. Save a decision with a reason to record it in the audit trail.

## Workbench and external advisories

- Assign or unassign a ticket from its card. Assignment changes are audited. The demo response targets are 15 minutes for escalation, 60 minutes for missing context, and four hours for routine review. The clock starts at ingestion or reopening and measures the first recorded analyst decision. A stronger route can tighten the target. These are demo settings.
- Open **Evidence and audit trail** for an event-time timeline. The handover panel gathers active cases, owners, missing context and the latest decision. Closing with a category feeds the closure counts.
- Open **Public advisories** and select **Refresh catalog** to fetch up to 25 recent entries from CISA's official KEV mirror. The app deduplicates by CVE ID and keeps saved entries if the feed fails. Public notices are for inventory review. Internal sign-in alerts arrive via the webhook. There is no connection to a company SIEM or identity provider in this local setup.
- Set `SOC_FEED_INTERVAL=3600` before starting Uvicorn to import at startup and about once an hour while the app is running. Without that setting, refresh is manual. The feed requires internet access and no API key.
- Analysts still validate findings and record decisions. The workbench does not perform containment or change accounts or devices. Company deployment requires authenticated ingestion, analyst identity and access control, and approved integrations.

## License

Distributed under the [MIT License](LICENSE).
