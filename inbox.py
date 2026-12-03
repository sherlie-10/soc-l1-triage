"""Render the analyst queue and evidence-backed handoff drafts."""
from collections import Counter
from datetime import datetime, timezone
from html import escape

from advisories import CATALOG_URL

ROUTE_LABELS = {
    "escalate": "Escalation recommended",
    "needs_context": "Needs context",
    "review": "Routine review",
}
FIELD_LABELS = {
    "subject": "Affected account",
    "sign_in_ref": "Sign-in reference",
    "sign_in": "Sign-in record",
    "device": "Device context",
    "mfa": "MFA result",
}
FIELD_CHECKS = {
    "subject": "Confirm the affected account in the source alert.",
    "sign_in_ref": "Find the sign-in reference in the source alert.",
    "sign_in": "Verify the referenced sign-in belongs to this tenant and account.",
    "device": "Check device posture in the authorized device records.",
    "mfa": "Check the authentication record for the MFA result.",
}


def render_alert(alert):
    evidence = "".join(
        f'<li><span>{FIELD_LABELS[item["source"]]} · <strong>{escape(item["value"])}</strong>'
        f'</span><code>{escape(item["id"])}</code></li>'
        for item in alert["evidence"]
    )
    rationale = "".join(f"<li>{escape(reason)}</li>" for reason in alert["rationale"])
    missing = ", ".join(FIELD_LABELS[field] for field in alert["missing_fields"])
    payload = alert["alert"]
    return f"""
        <section class="alert">
          <h4><code>{escape(payload["event_id"])}</code></h4>
          <time>{escape(payload["occurred_at"])}</time>
          <ul class="evidence">{evidence or "<li>No verified evidence attached.</li>"}</ul>
          <ul class="rationale">{rationale}</ul>
          <p><strong>Missing:</strong> {escape(missing or "None")}</p>
        </section>
    """


def render_ticket(ticket, transitions, closure_labels):
    ticket_id = ticket["id"]
    route, status = ticket["route"], ticket["status"]
    subject = ticket["subject"] or "Unknown subject"
    alerts = sorted(ticket["alerts"], key=lambda alert: alert["alert"]["occurred_at"])
    owner = escape(ticket["owner"] or "Unassigned")
    due = datetime.fromisoformat(ticket["response_due_at"])
    waiting = max(0, int((datetime.now(timezone.utc) - datetime.fromisoformat(ticket["opened_at"])).total_seconds() / 60))
    target = due.strftime("%d %b %H:%M UTC")
    if ticket["first_response_at"]:
        response = "Response late" if datetime.fromisoformat(ticket["first_response_at"]) > due else "Responded within target"
    else:
        response = f"{waiting} min waiting · {'Overdue' if datetime.now(timezone.utc) >= due else 'Due'} {target}"
    assignment = f"""
      <details><summary>Assign owner</summary><form data-ticket="{ticket_id}" data-endpoint="assignment">
        <label>Analyst<input name="analyst" required maxlength="128"></label>
        <label>Owner<input name="owner" maxlength="128" value="{escape(ticket["owner"] or "")}" placeholder="Leave blank to unassign"></label>
        <button>Save owner</button><p role="alert"></p>
      </form></details>
    """ if status != "closed" else ""
    categories = "".join(f'<option value="{key}">{label}</option>' for key, label in closure_labels.items())
    missing = dict.fromkeys(field for alert in alerts for field in alert["missing_fields"])
    checks = [FIELD_CHECKS[field] for field in missing]
    if route == "escalate":
        checks.insert(0, "Review the successful sign-in and its device or MFA signal. Attach the evidence IDs when escalating.")
    elif route == "review":
        checks.append("Confirm the sign-in outcome and check for related activity before deciding whether to close.")
    guidance = "".join(f"<li>{escape(check)}</li>" for check in checks)
    handoff = [f"Ticket #{ticket_id} | {ticket['tenant']} / {subject}", f"Suggested route: {ROUTE_LABELS[route]}"]
    for alert in alerts:
        handoff.append(f"Alert {alert['alert']['event_id']} at {alert['alert']['occurred_at']}")
        handoff.extend(f"- {reason}" for reason in alert["rationale"])
        handoff.extend(f"- {item['id']}: {item['value']}" for item in alert["evidence"])
        if alert["missing_fields"]:
            handoff.append("Missing: " + ", ".join(FIELD_LABELS[field] for field in alert["missing_fields"]))
    options = "".join(
        f'<option value="{action}">{action.title()}</option>' for action in transitions[status]
    )
    form = f"""
        <form data-ticket="{ticket_id}">
          <label>Analyst<input name="analyst" required maxlength="128" autocomplete="name"></label>
          <label>Action<select name="action">{options}</select></label>
          <label class="reason">Reason<input name="reason" required maxlength="2000"
            placeholder="What did you confirm or hand off?"></label>
          <label data-closure hidden>Closure category<select name="closure_category" disabled>{categories}</select></label>
          <button class="primary">Save decision</button><p role="alert"></p>
        </form>
    """ if options else "<p>This ticket is closed.</p>"
    audit = "".join(
        f'<li><strong>{escape(entry["action"].replace("_", " ").title())}</strong>'
        f' · {escape(entry["actor"])}<br>{escape(entry["reason"])}'
        f'<br>{escape(closure_labels.get(entry["category"], ""))} <time>{escape(entry["at"])}</time></li>'
        for entry in ticket["audit"]
    )
    search = " ".join([str(ticket_id), subject, ticket["tenant"]] + [
        value for alert in alerts for value in [
            alert["alert"]["event_id"], *(item["id"] for item in alert["evidence"])
        ]
    ])
    return f"""
        <article id="ticket-{ticket_id}" data-route="{route}" data-status="{status}"
          data-search="{escape(search)}">
          <header class="ticket-header">
            <div><p class="ticket-id">#{ticket_id} · {escape(ticket["tenant"])}</p>
            <h3>{escape(subject)}</h3></div>
            <div class="tags"><span class="route {route}">{ROUTE_LABELS[route]}</span>
            <span class="status">{status.title()}</span></div>
          </header>
          <p class="ticket-id">Owner: {owner} · {response}</p>
          {assignment}
          <div class="next"><h4>Suggested next checks</h4><ul>{guidance}</ul></div>
          <details>
            <summary>Evidence and audit trail <span>{len(alerts)} {'alert' if len(alerts) == 1 else 'alerts'}</span></summary>
            <h4>Alert timeline · UTC</h4><div class="alert-grid">{''.join(render_alert(alert) for alert in alerts)}</div>
            <h4>Decision history</h4><ol class="history">{audit}</ol>
          </details>
          <details>
            <summary>Handoff draft</summary>
            <label>Review and edit before sharing<textarea rows="6">{escape(chr(10).join(handoff))}</textarea></label>
            <button type="button" class="copy">Copy handoff</button> <span role="status"></span>
          </details>
          {form}
        </article>
    """


def render_inbox(tickets, transitions, closure_labels, feed):
    active = [ticket for ticket in tickets if ticket["status"] != "closed"]
    metrics = [
        ("Active tickets", len(active)),
        ("Escalation recommended", sum(t["route"] == "escalate" for t in active)),
        ("Needs context", sum(t["route"] == "needs_context" for t in active)),
        ("Alerts grouped", sum(len(t["alerts"]) - 1 for t in tickets)),
    ]
    tiles = "".join(f"<div><dt>{label}</dt><dd>{number}</dd></div>" for label, number in metrics)
    cards = "".join(render_ticket(ticket, transitions, closure_labels) for ticket in tickets)
    routes = "".join(f'<option value="{route}">{label}</option>' for route, label in ROUTE_LABELS.items())
    handover_items = []
    for ticket in active:
        missing = dict.fromkeys(
            FIELD_LABELS[field] for alert in ticket["alerts"] for field in alert["missing_fields"]
        )
        recent = next((entry for entry in reversed(ticket["audit"]) if entry["action"] in {"acknowledge", "escalate", "close"}), None)
        last = f' · Last decision: {recent["action"]} ({recent["reason"]})' if recent else ""
        gaps = ", ".join(missing) or "None"
        handover_items.append(
            f'<li><a href="#ticket-{ticket["id"]}">#{ticket["id"]} {escape(ticket["subject"] or "Unknown subject")}</a>'
            f' · {ROUTE_LABELS[ticket["route"]]} · {escape(ticket["owner"] or "Unassigned")}'
            f' · Missing: {escape(gaps)}{escape(last)}</li>'
        )
    handover = "".join(handover_items) or "<li>No active cases.</li>"
    closures = Counter(
        closure_labels.get(entry["category"], "Uncategorized")
        for ticket in tickets for entry in ticket["audit"] if entry["action"] == "close"
    )
    dispositions = "".join(f"<li>{label}: {count}</li>" for label, count in closures.items()) or "<li>No closure decisions yet.</li>"
    items = "".join(
        f'<li><strong>{escape(row["cve"])}</strong> · {escape(row["title"])}'
        f'<br>{escape(row["vendor"])} · {escape(row["product"])} · {escape(row["added"])}</li>'
        for row in feed["items"]
    ) or "<li>No advisories imported yet.</li>"
    feed_status = feed["status"] or {}
    checked = escape(feed_status.get("attempted", ""))
    feed_error = escape(feed_status.get("error") or "")
    return f"""<!doctype html>
    <html lang="en"><head><meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>SOC triage inbox</title><link rel="stylesheet" href="/static/inbox.css">
      <script defer src="/static/inbox.js"></script>
    </head><body>
      <header class="top"><div class="shell"><h1>Sign-in triage</h1><span>Local demo · Synthetic data</span></div></header>
      <main class="shell">
        <dl class="metrics">{tiles}</dl>
        <nav class="tags" aria-label="Workbench"><a href="#queue-title">Investigation queue</a>
          <a href="#handover">Shift handover</a><a href="#advisories">Public advisories</a></nav>
        <details id="handover" class="workspace-panel">
          <summary>Shift handover and closure trends</summary>
          <h4>Active investigations</h4><ul>{handover}</ul>
          <h4>Recorded closures</h4><ul>{dispositions}</ul>
        </details>
        <details id="advisories" class="workspace-panel">
          <summary>Public advisories · {len(feed["items"])} saved</summary>
          <p>Use these notices to check your asset inventory for exposure.</p>
          <p><a href="{CATALOG_URL}">CISA Known Exploited Vulnerabilities catalog</a></p>
          <p>{f"Last checked {checked}" if checked else ""} {feed_error}</p>
          <button type="button" id="sync-feed">Refresh catalog</button> <span id="feed-feedback" role="status"></span>
          <ul class="history">{items}</ul>
        </details>
        <section aria-labelledby="queue-title">
          <h2 id="queue-title">Investigation queue</h2>
          <div class="filters">
            <label>Search tickets<input id="search" type="search" placeholder="Account, ticket, alert or evidence ID"></label>
            <label>Suggested route<select id="route"><option value="">All routes</option>{routes}</select></label>
            <label>Status<select id="status"><option value="">All statuses</option><option value="active">Active</option>
              <option value="open">Open</option><option value="acknowledged">Acknowledged</option>
              <option value="escalated">Escalated</option><option value="closed">Closed</option></select></label>
          </div>
          <p id="results" role="status">{len(tickets)} tickets</p>
          <p id="empty" {'hidden' if tickets else ''}>No tickets to show.</p>
          {cards}
        </section>
      </main>
    </body></html>"""
