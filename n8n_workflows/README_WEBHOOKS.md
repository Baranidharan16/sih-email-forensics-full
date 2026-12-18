# n8n Workflow Inspection, Webhook Contract & Publishing Guide

This directory contains the inspected and website-integrated n8n AI agent workflows for **MailShield AEGIS (HackNorth 2026 — PS 2.3)**.

## 1. Inspected Workflows Inventory

| Agent | Workflow File | n8n ID | Webhook Path(s) | Auth Requirement | AI Model | Sub-workflow Dependencies | n8n Data Table Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **SENTINEL** | `sentinel_email_threat_detection.json` | `1RkJU2dsVWKkO5jl` | `POST /webhook/sentinel-mailshield-analyze` (added), `POST /webhook/intellisafe/analyze`, `GET /webhook/intellisafe/stats`, `GET /webhook/intellisafe/status` | `headerAuth` (`X-MailShield-Auth` / `X-API-Key`) | Groq `openai/gpt-oss-20b` + `whisper-large-v3-turbo` | None | `email_security_investigations` (`ebl27bxtfGWVLs5P`) |
| **ARGUS** | `argus_file_web_intelligence.json` | `rY1ZxujW546Dr5lH` | `POST /webhook/argus-mailshield-analyze` | `headerAuth` (`X-MailShield-Auth`) | Gemini Chat Model (`__aiGatewayManaged`) | `VXPrjRRj7AGq2jjK` (`aegis_pre_execution_guard_subworkflow.json`) | `argus_audit_log` |
| **HERMES** | `hermes_secure_email_agent.json` | `ZlUy8asioSxHrFbZ` | `POST /webhook/hermes-mailshield-analyze` (added), `GET /webhook/hermes-approval`, `POST /webhook/hermes-decision`, `POST /webhook/mailshield-guardian-callback` | `headerAuth` (`X-MailShield-Auth`) | Gemini Chat Model (`hepcHo2X1skiTrdK` / `models/gemini-3-flash-preview`) | `fyblvQM3U6f5rlW9` (SEARCH), `tc4REjJjGFALcNLU` (READ), `DTQcMPW88LoV69uG` (SEND) | `j33oIF03xYIwwCHj`, `nmQp8S1nUtNQZpVj`, `dcyzoD87crPu8Xzs`, `u74HOFj3Wn6mAd3P` |
| **AEGIS** | *(Under development)* | `N/A` | Configurable via `AEGIS_GUARDIAN_URL` | `X-API-Key` / `AEGIS_API_KEY` | Deterministic backend policies active locally | N/A | PostgreSQL / SQLite `aegis_audit_events` + `agent_action_passports` |

## 2. Key Security Fixes Applied During Inspection

1. **HERMES missing website webhook**: The exported HERMES JSON only had `Manual Test Trigger`, `Gmail Trigger (disabled)`, `hermes-approval`, `hermes-decision`, and `mailshield-guardian-callback`. Added authenticated `POST /webhook/hermes-mailshield-analyze` + webhook response node so the FastAPI backend can invoke HERMES directly.
2. **Unauthenticated HERMES webhooks**: Added `headerAuth` to `hermes-approval`, `hermes-decision`, and `mailshield-guardian-callback` so external callers cannot trigger decisions without the backend webhook secret.
3. **SENTINEL Gmail-coupled webhook**: The original `POST /webhook/intellisafe/analyze` only accepted `{ message_id }` and pulled directly from a single hardcoded Gmail credential in n8n. Added `POST /webhook/sentinel-mailshield-analyze` (`headerAuth`) to accept sanitized email metadata/body directly from the FastAPI backend (preserving single-mailbox OAuth on the backend).
4. **Hardcoded personal email & placeholder CORS**: Replaced hardcoded `sinisterspidey80@gmail.com` filter and `https://YOUR-DASHBOARD-DOMAIN.example` CORS header with `$env.OWNER_EMAIL` and `$env.MAILSHIELD_FRONTEND_URL`.
5. **ARGUS sub-workflow packaging**: Added `aegis_pre_execution_guard_subworkflow.json` matching `VXPrjRRj7AGq2jjK` so ARGUS's `AEGIS Pre-Execution Guard` node can be resolved cleanly.

## 3. Publishing Order in n8n

1. Create **Header Auth** credential in n8n (`Name`: `X-MailShield-Auth`, `Value`: your strong random secret).
2. Create the required n8n Data Tables (`argus_audit_log`, `email_security_investigations`, and the 4 HERMES tables).
3. **Publish sub-workflows FIRST** before parent workflows:
   - Import & publish `aegis_pre_execution_guard_subworkflow.json` (`VXPrjRRj7AGq2jjK`) before `argus_file_web_intelligence.json`.
   - Import & publish HERMES guarded tool sub-workflows (`fyblvQM3U6f5rlW9`, `tc4REjJjGFALcNLU`, `DTQcMPW88LoV69uG`) before `hermes_secure_email_agent.json`.
4. Import & publish `sentinel_email_threat_detection.json`, `argus_file_web_intelligence.json`, and `hermes_secure_email_agent.json`, selecting your Header Auth credential on each Webhook node.
5. Set environment variables on Render / `backend/.env`:
   ```env
   N8N_BASE_URL=https://your-instance.app.n8n.cloud
   N8N_AUTH_HEADER_NAME=X-MailShield-Auth
   SENTINEL_WEBHOOK_URL=https://your-instance.app.n8n.cloud/webhook/sentinel-mailshield-analyze
   SENTINEL_WEBHOOK_SECRET=<your-header-auth-secret>
   ARGUS_WEBHOOK_URL=https://your-instance.app.n8n.cloud/webhook/argus-mailshield-analyze
   ARGUS_WEBHOOK_SECRET=<your-header-auth-secret>
   HERMES_WEBHOOK_URL=https://your-instance.app.n8n.cloud/webhook/hermes-mailshield-analyze
   HERMES_DECISION_URL=https://your-instance.app.n8n.cloud/webhook/hermes-decision
   HERMES_WEBHOOK_SECRET=<your-header-auth-secret>
   AEGIS_GUARDIAN_URL=   # Leave empty while AEGIS n8n workflow is under development
   ```
