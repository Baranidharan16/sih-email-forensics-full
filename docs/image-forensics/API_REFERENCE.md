# Image Forensics — API Reference

- **Base URL (Local)**: `http://127.0.0.1:8000`
- **Base URL (Docker → Host Windows)**: `http://host.docker.internal:8000`
- **Authentication**:
  - When `IMAGE_FORENSICS_API_KEY` is set in `.env`: pass `X-API-Key: <key>` or `Authorization: Bearer <key>`.
  - When `IMAGE_FORENSICS_API_KEY` is unset: open for local development.

## Endpoints

### 1. `POST /api/forensics/analyze`
Submit an image (`multipart/form-data`, field `file`).
- Query param: `async_mode` (`true` default, or `false` for synchronous).
- Response (`202 Accepted`):
```json
{
  "analysis_id": "imgf_a1b2c3d4e5f67890",
  "status": "queued",
  "created_at": "2026-12-17T15:00:00+00:00",
  "message": "Image accepted for asynchronous forensic analysis.",
  "endpoints": {
    "status": "/api/forensics/status/imgf_a1b2c3d4e5f67890",
    "results": "/api/forensics/results/imgf_a1b2c3d4e5f67890",
    "events": "/api/forensics/events/imgf_a1b2c3d4e5f67890",
    "report": "/api/forensics/report/imgf_a1b2c3d4e5f67890"
  }
}
```

### 2. `GET /api/forensics/status/{analysis_id}`
Poll until `status` is `"completed"` or `"failed"`.

### 3. `GET /api/forensics/results/{analysis_id}`
Returns `metadata`, `findings[]`, `risk_assessment`, and `visuals`.

### 4. `GET /api/forensics/events/{analysis_id}`
Returns chronological `ProcessingEvent[]` for each of the 9 stages.

### 5. `GET /api/forensics/report/{analysis_id}`
Returns the final structured forensic report (`409 Conflict` if still processing).

## Error Codes
- `400 Bad Request`: Empty file.
- `401 Unauthorized`: Missing or invalid `X-API-Key` / `Bearer` token.
- `404 Not Found`: Unknown or expired `analysis_id`.
- `409 Conflict`: Report requested before analysis completed.
- `413 Payload Too Large`: File exceeds `IMAGE_FORENSICS_MAX_BYTES`.
