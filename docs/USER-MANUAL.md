# SOC L1 Workbench
Local demo user manual

## 1. Open the workbench
Follow the repository README to install the dependencies. Run the local server and replay script, then open http://127.0.0.1:8000/. The replay creates eight investigation tickets from synthetic sign-in alerts. The demo requires no model credentials.

## 2. Start your shift
Open Shift handover and closure trends to review active cases, owners, evidence gaps, and recent decisions. Search the queue by account, ticket, alert, or evidence ID. Filter by suggested route or status. Use Assign owner to record who will handle a case.

## 3. Investigate
Read Suggested next checks. Expand Evidence and audit trail to see the UTC timeline, rule rationale, missing fields, and evidence IDs. For escalation recommendations, verify the successful sign-in and the unmanaged device or denied MFA. For missing context, identify what still needs a lookup. For routine review, confirm the outcome and look for related activity before deciding.

## 4. Save a decision
Enter your analyst name and a reason. Acknowledge an open ticket when you begin reviewing it, escalate when it needs deeper investigation, or close it with an appropriate closure category. Confirm the decision appears in Decision history.

## 5. Hand off a case
Open Handoff draft to review and edit the evidence IDs, rationale, and gaps. Copy the draft into your approved communication channel. Use the shift handover view to check that the next analyst can identify the owner and remaining work.

## 6. Check public advisories
Open Public advisories and select Refresh catalog to import recent CISA Known Exploited Vulnerabilities entries. Check the vendor, product and CVE against your asset inventory. The public feed requires internet access. Saved notices remain visible if a refresh fails.

## Practice with the replay
Open Alex's escalation ticket. Find the successful sign-in, unmanaged device and denied MFA. Acknowledge it with a reason and verify the entry in Decision history. Then open Jo's ticket and identify the missing device record and the evidence still available.

## Response targets and scope
The demo targets a first recorded decision within 15 minutes for escalation, 60 minutes for missing context and four hours for routine review. Assigning an owner leaves the clock running. The workbench runs locally with synthetic internal telemetry and no analyst authentication. Company deployment requires approved integrations and access controls.
