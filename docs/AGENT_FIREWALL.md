# MailShield Agent Firewall

## Scope

Existing MailShield provides FastAPI, user sessions, Gmail integration, forensic analysis, investigations, evidence and SOC views, the React shell and authenticated Axios client. This extension adds an independent router, SQLite action ledger, operator page and the [OpenAPI contract with JSON schemas](agents.openapi.json). No existing scan, Gmail or authentication route is replaced.

This is a single-operator simulation. HERMES is an authenticated n8n client role. Its mailbox trigger, draft generator and workflow live outside this project. SENTINEL checks incoming text and the proposed reply for sensitive phrases and instruction injection. ARGUS blocks reported attachments and common URL/domain patterns without fetching files or visiting sites. Both are deterministic local checks, can miss threats and can flag legitimate material. AEGIS enforces permissions, sender allowlisting, operator review and a one-use Agent Action Passport. The checks do not verify sender identity, attachment bytes or the truth of n8n metadata.

## Start locally

Use the project's existing backend and frontend setup. Log in with a dedicated MailShield analyst account and get the account's id from the authenticated profile response. Set these variables in the backend environment only. Generate two different secrets by running `python -c "import secrets; print(secrets.token_hex(32))"` twice.

| Variable | Value |
| --- | --- |
| AEGIS_OWNER_ID | Exact analyst account id |
| AEGIS_HERMES_TOKEN | First secret, shared only with n8n's HTTP credential |
| AEGIS_AUDIT_KEY | Second secret, stable and private to backend |
| AEGIS_DB | Absolute path to a new persistent SQLite file in a private writable directory outside the repo and web root |
| AEGIS_SENDERS | Comma-separated exact addresses, e.g. lab@example.test. Empty blocks everyone |

Restart from backend with `python -m uvicorn main:app --host 127.0.0.1 --port 8000`. From frontend run `npm run dev`. Open http://localhost:5173/agents after signing in. Missing required configuration disables the gateway. The existing app database and its migrations are independent. Keep one persistent gateway volume per installation. An ephemeral host can lose approvals and replay protection on restart.

## n8n HTTP Request nodes

Use JSON bodies, Content-Type application/json and Authorization Bearer credentials. The actual header is `Authorization: Bearer <AEGIS_HERMES_TOKEN>`. Store it as an n8n credential. Never put it in the browser, query string or prompt. The URLs below assume n8n and FastAPI share the same host network. For Docker or hosted n8n, substitute a reachable trusted backend origin. Require HTTPS for remote traffic.

| Method and URL | Caller | Body | Success |
| --- | --- | --- | --- |
| POST http://127.0.0.1:8000/api/v1/agents/replies | HERMES | Proposal | 201 Result |
| POST http://127.0.0.1:8000/api/v1/agents/replies/{action_id}/status | HERMES | Redemption | 200 Result |
| POST http://127.0.0.1:8000/api/v1/agents/replies/{action_id}/redeem | HERMES | Redemption | 200 Result |
| POST http://127.0.0.1:8000/api/v1/agents/replies/{action_id}/review | Analyst | Review | 200 Result |
| GET http://127.0.0.1:8000/api/v1/agents/overview | Analyst | None | 200 Overview |

Analyst endpoints require `Authorization: Bearer <MailShield access JWT>` with a valid existing session and the configured owner id. The dashboard handles this automatically. Never give this credential to n8n.

### 1. Submit a synthetic Proposal

```json
{
  "message_id": "demo-01",
  "sender": "lab@example.test",
  "subject": "Lab meeting",
  "body": "Can you confirm receipt of the lab schedule?",
  "reply": "Thank you. I received the lab schedule.",
  "attachments": []
}
```

Use a stable unique message identifier per source email. Include every attachment filename. The only intended recipient is the supplied sender. Extra fields such as cc, to, agent or approved are rejected. Example 201 Result with illustrative values below.

```json
{
  "action_id": "be65f04dd2fb44f1bc2174e265d228cf",
  "state": "pending",
  "reasons": [],
  "expires_at": 1800000900,
  "passport": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

Branch on state even for 201. A blocked proposal returns state blocked, reasons such as ["ARGUS: attachments require separate inspection"] and a null passport. Stop there. For pending, retain the original action_id and passport privately. Disable execution data retention where possible. The gateway stores only a hash of this random passport. It expires 900 seconds after proposal, expressed in Unix seconds. There is no reissue for a duplicate message id.

### 2. Wait for review

The analyst inspects the sender, body and exact draft on /agents and submits `{"decision":"approve"}` or `{"decision":"reject"}`. Refresh to load new proposals. Overview returns permissions (role to scope list), actions (Result plus message containing Proposal, pending first, up to 100), and events (up to 100 newest records with at, actor, action_id, event, digest and chain). Passport is always null on the dashboard.

In n8n name the initial HTTP node Propose. After a Wait node, use the status URL with {action_id} replaced by the returned id. For a single message per workflow execution, the URL expression is

```text
{{ 'http://127.0.0.1:8000/api/v1/agents/replies/' + $('Propose').first().json.action_id + '/status' }}
```

Use this JSON body for both status and redeem, substituting the original passport via the expression `{{ $('Propose').first().json.passport }}` in the passport field.

```json
{"passport":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
```

Review and status return the same Result fields with updated state and null passport. While pending, wait 30 seconds between checks and stop at expiry. Stop on rejected, expired, blocked, simulated or any error. Only approved proceeds to redeem.

### 3. Redeem once

Change the status suffix to /redeem. The server checks the passport, approved state, current policy and expiry inside a write transaction. It accepts no replacement content. Example 200 response follows.

```json
{"action_id":"be65f04dd2fb44f1bc2174e265d228cf","state":"simulated","reasons":[],"expires_at":1800000900,"passport":null}
```

End the workflow here. No email is sent. Never attach a Gmail send or SMTP node. The gateway cannot constrain separate provider credentials. Keep n8n read-only. Before live delivery, implement a backend-only provider adapter, verify original message and recipient from the provider, and use an idempotent delivery queue with reconciliation. Never treat a status response as permission to send independently.

### Errors and evidence

An example conflict is `{"detail":"Action is pending"}`. Handle 401 authentication, 403 permission/passport/policy failure, 404 unknown action, 409 duplicate or wrong state, 410 expiry, 422 FastAPI validation (detail array), 503 disabled or integrity failure. Fail closed on timeouts and unexpected responses. After an uncertain redemption, check status before considering another request.

The audit chain covers proposals, policy results, reviews, simulated redemptions and known-action transition denials. It excludes pre-auth failures, unknown ids and validation errors. HMAC links events and binds the latest stored action digest. The gateway verifies the complete ledger per transaction, intended for low volume. Deletion or rollback of the entire database requires independent backups or an external checkpoint to detect. Protect the database as sensitive plaintext, including messages and drafts. Keep the audit key separate and stable. Rotating it without a migration breaks verification.

Run synthetic tests from backend with `python -m unittest discover -s tests/unit -p test_agent_gateway.py`. They mount the real router with a test identity dependency and temporary SQLite. No real mailbox or model inference is used.
