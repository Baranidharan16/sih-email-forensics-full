# n8n Integration Guide — Image Forensics

## 1. Localhost vs Docker Networking
- **Native Windows n8n**: Use `http://127.0.0.1:8000`
- **n8n inside Docker**: `localhost` inside the container refers to the container itself, **not** Windows. Use `http://host.docker.internal:8000` (and ensure MailShield is started with `HOST=0.0.0.0` if needed).

## 2. Authentication
- Set `IMAGE_FORENSICS_API_KEY` in `backend/.env`.
- In n8n HTTP Request nodes, add header `X-API-Key: {{$env.IMAGE_FORENSICS_API_KEY}}`.

## 3. Workflow Pattern
1. **Submit**: `POST /api/forensics/analyze?async_mode=true` with `multipart/form-data` (`file` field).
2. **Poll**: Loop `Wait (1s)` → `GET /api/forensics/status/{analysis_id}` until `status === "completed"` or `"failed"`.
3. **Retrieve Report**: `GET /api/forensics/report/{analysis_id}` (returns `risk_assessment`, `findings`, `metadata`, `stage_summary`).
4. **Route**: Branch on `risk_assessment.score >= 50` or `risk_assessment.level`.
5. **Avoid Duplicates**: Check `metadata.sha256` against your n8n store/cache before re-submitting.
