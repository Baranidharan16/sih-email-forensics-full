# Image Forensics — Integration Handoff for n8n AI Assistant

## 1. What Image Forensics Does
Local, privacy-preserving image forensics: LSB steganography analysis, RGB channel decomposition, bit-plane extraction (0–7), EXIF metadata inspection, embedded/appended file scanning, Morse code detection/decoding, and explainable risk assessment.

## 2. Architecture & Code Locations
- **Forensic Engine**: `backend/image_forensics/engine.py`
- **Models & Storage**: `backend/image_forensics/models.py`, `backend/image_forensics/storage.py`
- **Auth**: `backend/image_forensics/auth.py`
- **FastAPI Router**: `backend/routes/image_forensics.py` (mounted in `backend/main.py`)
- **Frontend Page**: `frontend/src/pages/ImageForensicsPage.tsx` (route `/image-forensics`)
- **OpenAPI Spec**: `docs/image-forensics/openapi.yaml`
- **Importable n8n Workflow**: `docs/image-forensics/n8n-workflow-image-forensics.json`

## 3. Starting Local Services
From project root:
```bash
python run.py
```
Backend listens on `http://127.0.0.1:8000` (or `HOST=0.0.0.0` for Docker access via `http://host.docker.internal:8000`).

## 4. Authentication
Set `IMAGE_FORENSICS_API_KEY` in `backend/.env` (see `docs/image-forensics/.env.forensics.example`). Pass `X-API-Key: <key>` in all n8n HTTP Request nodes.

## 5. Endpoints
- `POST /api/forensics/analyze?async_mode=true` (multipart `file`) → returns `analysis_id`
- `GET /api/forensics/status/{analysis_id}` → poll until `completed` or `failed`
- `GET /api/forensics/events/{analysis_id}` → 9-stage processing events
- `GET /api/forensics/results/{analysis_id}` → findings + visuals + risk
- `GET /api/forensics/report/{analysis_id}` → final structured report

## 6. What Must Never Be Modified
- Do not modify `backend/image_forensics/engine.py` or `backend/main.py` to connect n8n.
- Do not send images to external cloud APIs.

## 7. Common Connection Failures
- `ECONNREFUSED 127.0.0.1:8000` from Docker n8n → use `http://host.docker.internal:8000` and start backend with `HOST=0.0.0.0`.
- `401 Unauthorized` → verify `X-API-Key` matches `IMAGE_FORENSICS_API_KEY`.
- `409 Conflict` on `/report/{id}` → analysis still running; poll `/status/{id}` first.
