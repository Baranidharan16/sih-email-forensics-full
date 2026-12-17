# Image Forensics — Architecture Documentation

## 1. Overview
The **Image Forensics** feature is an independent, local-only forensic analysis subsystem integrated into MailShield. It is designed so that:
- The **forensic engine** (`backend/image_forensics/`) has zero dependency on the frontend or n8n.
- The **REST API** (`backend/routes/image_forensics.py`) exposes predictable JSON endpoints for both the React UI and external local clients (such as n8n).
- The **frontend** (`frontend/src/pages/ImageForensicsPage.tsx`) is an isolated route (`/image-forensics`) that works without n8n.

## 2. Processing Pipeline (9 Stages)
1. `image_ingestion`: Validates file size (`IMAGE_FORENSICS_MAX_BYTES`, default 20 MB) and magic-byte signatures (PNG, JPEG, GIF, BMP, TIFF, WEBP), computes SHA-256, and loads dimensions.
2. `pixel_grid_inspection`: Extracts RGB pixel array, computes spatial gradients, and generates a 16×16 pixel-grid telemetry matrix.
3. `rgb_decomposition`: Separates Red, Green, and Blue channels and renders base64 PNG channel previews.
4. `bit_plane_extraction`: Extracts bit-planes 0–7 from luminance, computes Shannon entropy per plane, and renders Bit-Plane 0 (LSB), 1, and 7 (MSB).
5. `statistical_analysis`: Computes LSB bit balance, entropy, and deviation to classify LSB steganography indicators (`detected`, `not_detected`, `inconclusive`).
6. `metadata_inspection`: Extracts EXIF tags via Pillow without executing any embedded content.
7. `embedded_content_scanning`: Scans for trailing bytes after JPEG `FFD9` / PNG `IEND` and embedded file signatures (`PK\x03\x04`, `%PDF-`, `MZ`, `<script`, etc.).
8. `morse_analysis`: Scans LSB bitstreams and raw printable ASCII for identifiable Morse code (`.-`) sequences and decodes them.
9. `forensic_classification`: Aggregates findings into an explainable `risk_assessment` (`0–100`, `low`/`medium`/`high`/`critical`) and structured report.

## 3. Privacy & Security Boundaries
- **100% Local**: No external AI inference, no cloud image uploads, no third-party APIs.
- **Path Traversal Prevention**: All uploaded filenames are sanitized via `sanitize_filename()`.
- **Retention**: Analysis records are held in memory with configurable TTL (`IMAGE_FORENSICS_RETENTION_SECONDS`, default `3600` seconds).
- **Authentication**: Local API key (`IMAGE_FORENSICS_API_KEY` via `X-API-Key` or `Authorization: Bearer`) or MailShield JWT.
