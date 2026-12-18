# 🛡️ MailShield — AI-Powered Email Threat Detection & Forensic Intelligence Platform

<div align="center">

![MailShield SOC Platform](frontend/src/assets/hero.png)

[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB.svg?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![React](https://img.shields.io/badge/React-19+-61DAFB.svg?style=for-the-badge&logo=react&logoColor=black)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0+-3178C6.svg?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org)
[![Vite](https://img.shields.io/badge/Vite-6.0+-646CFF.svg?style=for-the-badge&logo=vite&logoColor=white)](https://vitejs.dev)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-v4-38B2AC.svg?style=for-the-badge&logo=tailwind-css&logoColor=white)](https://tailwindcss.com)
[![Google Gemini AI](https://img.shields.io/badge/Gemini_AI-1.5_Flash-4285F4.svg?style=for-the-badge&logo=google&logoColor=white)](https://ai.google.dev)
[![License](https://img.shields.io/badge/License-MIT-green.svg?style=for-the-badge)](LICENSE)

**HackNorth 2026 — Polar Edition (VIT Chennai) · Track: RAG & Agents · Problem Statement: PS 2.3 — Agent Firewall**  
*Upgraded from Smart India Hackathon (SIH) PS 26106 · MailShield AEGIS Multi-Agent Cybersecurity Platform*

</div>

---

## 📌 Executive Summary

**MailShield** is a comprehensive, enterprise-grade Email Forensics & Threat Intelligence Platform tailored for **SOC Analysts**, **Cybersecurity Teams**, and **Digital Forensic Investigators**.

It ingests raw email artifacts (`.eml`, `.msg`), parses deep RFC 5322 header hierarchies, extracts indicators of compromise (IOCs), correlates lookalike domains and routing hops, calculates deterministic explainable risk scores across 7 forensic dimensions, builds interactive threat infrastructure graphs, and anchors evidence to an immutable cryptographic SHA-256 ledger.

---

## ✨ Key Capabilities & System Features

```
                                  ┌────────────────────────┐
                                  │   RAW EMAIL (.eml)     │
                                  └───────────┬────────────┘
                                              │
                     ┌────────────────────────┴────────────────────────┐
                     ▼                                                 ▼
        ┌─────────────────────────┐                       ┌─────────────────────────┐
        │   RFC 5322 MIME Parser  │                       │ Cryptographic SHA-256   │
        │   Header Hop Extraction │                       │ Evidence Hash Anchor    │
        └────────────┬────────────┘                       └────────────┬────────────┘
                     │                                                 │
        ┌────────────┴─────────────────────────────────────────────────┴────────────┐
        ▼                                                                           ▼
┌───────────────────────────────┐                                   ┌───────────────────────────────┐
│   FORENSIC ANALYSIS ENGINE    │                                   │   INTELLIGENCE & RESPONSE     │
├───────────────────────────────┤                                   ├───────────────────────────────┤
│ • SPF / DKIM / DMARC Auth     │                                   │ • Attack Graph Visualization  │
│ • Lookalike Domain Levenshtein│                                   │ • Relay Geolocation Intel     │
│ • Deceptive URL Risk Analyzer │                                   │ • SOC Alert Triage Queue      │
│ • Social Engineering Heuristic│                                   │ • Gemini AI Forensic Chatbot  │
│ • 7-Dimension Weighted Scoring│                                   │ • Immutable Integrity Ledger  │
└───────────────────────────────┘                                   └───────────────────────────────┘
```

### 1. 🔍 Deep Forensic Header & Routing Hop Extraction
- Full RFC 5322 / MIME structure disassembly, multi-part attachment analysis, and cryptographic checksumming.
- Chronological relay hop reconstruction through `Received` headers with hop timestamps, host mapping, and IP extraction.

### 🔬 Independent Image Forensics Lab (`/image-forensics`)
- **100% Local Processing**: Zero external cloud image uploads or third-party AI inference.
- **9-Stage Computer Vision Pipeline**: Live event-synchronized visualization covering Image Ingestion (magic-byte & SHA-256), Pixel-Grid Telemetry, RGB Channel Decomposition, Bit-Plane Extraction (0–7), LSB Statistical Analysis, EXIF Metadata Inspection, Embedded/Trailing File Scanning, Morse Code Detection & Decoding, and Explainable Risk Classification.
- **n8n Integration Ready**: Standalone REST API (`/api/forensics/analyze`, `/status/{id}`, `/results/{id}`, `/events/{id}`, `/report/{id}`) with `X-API-Key` auth, OpenAPI spec (`docs/image-forensics/openapi.yaml`), importable n8n workflow (`docs/image-forensics/n8n-workflow-image-forensics.json`), and full handoff guide (`docs/INTEGRATION_HANDOFF.md`).

### 2. 🛡️ Email Authentication & Domain Spoofing Verification
- Corroborates SPF, DKIM, and DMARC alignment status.
- Evaluates `From` ↔ `Reply-To` and `From` ↔ `Return-Path` alignment to detect display-name spoofing and cousin-domain impersonation (Levenshtein distance & Unicode homograph detection).

### 3. 🌐 Email Origin Geolocation Intelligence
- Maps public IP infrastructure associated with observed relay hops.
- Determines Autonomous System Number (ASN), ISP, hosting organization, and geographic region.
- *Strict forensic attribution disclaimer*: Reflects observed mail infrastructure, not necessarily the attacker's physical location.

### 4. 🕸️ Interactive Attack Relationship Graph
- Dynamic node-link visualization mapping the campaign topology: Senders, Lookalike Domains, Relay Infrastructure, Embedded URLs, and Suspicious Attachments.

### 5. 🚨 Advanced SOC Threat Center & Incident Triage
- Live alert triage queue with real-time severity badges (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
- Automatic emergency alert banners and helpline protocols for high-risk cases.
- One-click email quarantine action and tier-1/tier-2 escalation playbooks.

### 6. 🤖 Autonomous Gemini AI Forensic Assistant
- Floating conversational AI chatbot grounded directly in the active investigation's extracted artifacts.
- Explains obfuscated payloads, queries threat intent, and formulates incident response actions.

### 7. ⛓️ Evidence Vault & Cryptographic Integrity Ledger
- SHA-256 evidence anchoring with tamper-evident cryptographic block hash chains.
- Guarantees chain of custody and forensic admissibility for digital evidence.

### 8. 🔮 Crystal Transparent Glassmorphism UI
- Ultra-modern dark cybersecurity interface with `backdrop-filter: blur(24px)`, specular light highlights, live telemetry feeds, and ambient glow refraction.

---

## 🏗️ Architecture & Technology Stack

| Layer | Technologies Used | Purpose |
|---|---|---|
| **Frontend** | React 19, TypeScript, Vite, Tailwind CSS v4, Lucide Icons | Reactive SOC dashboard, glassmorphism UI, interactive attack graph |
| **Backend** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2 | High-throughput async REST API, forensic analysis pipeline |
| **Database** | SQLite (default development) / PostgreSQL | Relational storage for cases, IOCs, alerts, and ledger blocks |
| **AI / LLM** | Google Gemini 1.5 Flash API | Multimodal artifact reasoning, intent classification, chatbot |
| **Security & Cryptography** | `hashlib` (SHA-256), Levenshtein distance, regex | Cryptographic integrity, spoof detection, URL sanitization |

---

## 📁 Repository Structure

```
.
├── backend/                        # FastAPI Python Backend
│   ├── app/
│   │   ├── api/v1/                 # REST API Route Endpoints
│   │   │   ├── investigations.py   # Investigation lifecycle & evidence analysis
│   │   │   ├── chat.py             # Forensic AI Chatbot API
│   │   │   ├── alerts.py           # SOC Alert Triage endpoints
│   │   │   ├── blockchain.py       # Cryptographic Integrity Ledger API
│   │   │   ├── dashboard.py        # Real-time telemetry stats
│   │   │   └── reports.py          # PDF / JSON report generation
│   │   ├── core/                   # Global configuration & security settings
│   │   ├── db/                     # Database models, schemas, and sessions
│   │   ├── forensic/               # Core forensic parsing & scoring modules
│   │   │   ├── auth_analyzer.py    # SPF / DKIM / DMARC verification
│   │   │   ├── domain_analyzer.py  # Lookalike / Homograph domain algorithms
│   │   │   ├── url_analyzer.py     # Suspicious link & redirect analysis
│   │   │   ├── received_parser.py  # Relay hop & routing reconstruction
│   │   │   ├── scoring.py          # 7-dimension explainable scoring model
│   │   │   └── social_engineering.py # Cognitive manipulation heuristics
│   │   ├── forensic_ai/            # Gemini AI integration & reasoning engines
│   │   ├── intel/                  # Attack graph & threat intelligence
│   │   └── reports/                # Report templating & PDF exporter
│   ├── requirements.txt            # Python dependencies
│   └── tests/                      # Unit & integration test suites
├── frontend/                       # React 19 + TypeScript + Vite Frontend
│   ├── src/
│   │   ├── api/client.ts           # Axios REST API client
│   │   ├── components/             # Reusable UI & forensic widgets
│   │   │   ├── AttackGraphPanel.tsx# Interactive threat topology graph
│   │   │   ├── GeoOriginIntelPanel.tsx # Source infrastructure intel
│   │   │   ├── SOCAlertPanel.tsx   # Critical incident banner
│   │   │   ├── SOCHelpline.tsx     # Emergency escalation protocol
│   │   │   ├── SOCThreatCenter.tsx # Incident triage console
│   │   │   ├── MailShieldChatbot.tsx # Floating AI assistant
│   │   │   ├── Badges.tsx          # Glassmorphic severity pills
│   │   │   └── forensic-ai/        # AI evidence reasoning panels
│   │   ├── pages/                  # Main route pages
│   │   │   ├── DashboardPage.tsx   # SOC Command Center
│   │   │   ├── UploadPage.tsx      # Email analysis ingestion console
│   │   │   ├── HistoryPage.tsx     # Case history & IOC filter
│   │   │   ├── InvestigationDetailPage.tsx # 18-panel forensic breakdown
│   │   │   ├── AlertsPage.tsx      # Active threat triage
│   │   │   ├── EvidenceVaultPage.tsx # Preserved SHA-256 records
│   │   │   └── IntegrityLedgerPage.tsx # Cryptographic block chain
│   │   ├── index.css               # Glassmorphism design tokens
│   │   └── types/investigation.ts  # TypeScript forensic data interfaces
│   └── package.json                # Frontend dependencies
├── test_data/                      # Synthetic test email corpus (.eml)
├── docs/                           # Architecture, threat model & API specs
├── docker-compose.yml              # Containerized multi-service deployment
├── run.py                          # Unified launcher for Backend + Frontend
├── start.bat                       # Windows double-click launcher
└── README.md                       # Comprehensive documentation
```

---

## 🚀 Quickstart Guide

### Prerequisites
- **Python 3.11+**
- **Node.js 18+** & **npm**
- *(Optional)* **Docker & Docker Compose**

---

### Option A: Unified Launcher (Recommended)

1. Clone the repository:
   ```bash
   git clone https://github.com/Baranidharan16/sih-email-forensics-full.git
   cd sih-email-forensics-full
   ```

2. Run the automated launcher:
   ```bash
   python run.py
   ```
   *This automatically installs dependencies, sets up the virtual environment, and starts both backend (port 8000) and frontend (port 5173).*

---

### Option B: Manual Setup

#### 1. Backend Setup
```bash
cd backend
python -m venv .venv

# On Windows:
.venv\Scripts\activate
# On Linux/macOS:
source .venv/bin/activate

pip install -r requirements.txt

# Start FastAPI server
uvicorn app.main:app --reload --port 8000 --host 0.0.0.0
```

#### 2. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```

---

### Option C: Docker Deployment

```bash
docker-compose up --build
```

---

## 🔬 v2: Real-time detection & forensic verdict

See **[docs/FORENSIC_PLATFORM_V2.md](docs/FORENSIC_PLATFORM_V2.md)** for the pipeline, models, evaluation results, forensic verdict, geolocation, ledger, privacy and retraining guide.

## 🧪 v3: Isolated sandbox, AI security, GRC, VAPT & SOC alarms

`Email → AI Threat Detection → Suspicious → Quarantine → Isolated Sandbox → Threat Report → Blockchain Audit Log → SOC alarm`

* **Isolated sandbox** (`sandbox/`, its own Docker service) statically analyses quarantined attachments, URLs and HTML — file type by magic bytes, SHA-256/MD5, entropy, strings & IOCs, VBA macros, PDF JavaScript/actions, archives, HTML smuggling, disguised executables — and returns **Safe / Suspicious / Malicious** with reasons. Nothing is executed and no credentials, database or host files are exposed to it.
* **AI security** — prompt injection aimed at AI assistants/filters, hidden text, zero-width/homoglyph evasion, AI-written lure likelihood, and the guardrails protecting MailShield's own AI.
* **GRC** — maps evidence to IT Act 2000, BNS 2023, CERT-In 2022 (6-hour reporting), DPDP Act 2023, RBI, SEBI and GoI e-mail policy.
* **VAPT** — attacker intent, kill chain, MITRE ATT&CK and *where* the exploited weakness is, with fixes.
* **SOC alarms** — red alarm bar + siren + browser notification until acknowledged, configurable at `/soc/config`, optional Slack/Teams/SIEM webhook.

Details, API, env vars and Render steps: [`docs/SANDBOX_AND_ADVANCED_PIPELINE.md`](docs/SANDBOX_AND_ADVANCED_PIPELINE.md).

## 🧭 Local Development (new laptop)

1. Install **Python 3.12**, **Node.js 20+**, **Git**.
2. `git clone https://github.com/Baranidharan16/sih-email-forensics-full.git && cd sih-email-forensics-full`
3. Backend:
   ```bash
   cd backend
   python -m venv .venv
   .venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
   pip install -r requirements.txt
   copy .env.example .env            # macOS/Linux: cp .env.example .env
   # edit .env: set JWT_SECRET_KEY (and Google/Gemini keys if you use them)
   uvicorn main:app --reload --port 8000
   ```
   SQLite (`backend/forensics.db`) is created automatically for local work. To share
   accounts with production instead, put the production `DATABASE_URL` in `.env`.
4. Frontend (second terminal):
   ```bash
   cd frontend
   npm ci
   npm run dev          # http://localhost:5173  (add "-- --host" to open from a phone on your Wi-Fi)
   ```
   The Vite dev server proxies `/api` to `http://127.0.0.1:8000` — no URLs to edit.
5. Test: open http://localhost:5173 → Register → you land on the dashboard → refresh (still
   signed in) → Sign out. Backend tests: `cd backend && python -m pytest tests/test_auth_isolation.py -q`.
6. Gmail OAuth locally: add `http://localhost:8000/auth/google/callback` as an authorized
   redirect URI in Google Cloud and set the same value in `GOOGLE_REDIRECT_URI`.

## ☁️ Production Deployment (GitHub → Render: one service + PostgreSQL)

Live: **https://mailshield-sih.onrender.com**

```
Browser (any laptop/phone) ──HTTPS──▶ Render web service "mailshield-sih" (Docker)
                                        ├─ React SPA (built into the image)
                                        ├─ FastAPI API  (/api/*, /auth/google/*)
                                        ├─ Real-time Gmail monitor (background task)
                                        └─ Render PostgreSQL "mailshield-db" (ONE shared database)
```
Frontend and API share one origin, so login cookies are first-party and there is no CORS setup to get wrong.

### Deploy / update
* Render → **New → Blueprint** → this repo (uses `render.yaml` + root `Dockerfile`). Every `git push` to `main` redeploys automatically.
* Render → mailshield-sih → **Environment** (secrets are entered here, never committed):

| Key | Value |
|---|---|
| `DATABASE_URL` | External PostgreSQL connection string, e.g. Neon: `postgresql://user:password@ep-xyz.aws.neon.tech/neondb?sslmode=require` |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | from the same Google OAuth client |
| `GOOGLE_REDIRECT_URI` | `https://mailshield-sih.onrender.com/auth/google/callback` |
| `GEMINI_API_KEY` | AI explanations (optional) |
| `SARVAM_API_KEY` | voice assistant (optional) |
| `FERNET_KEY` | optional; OAuth tokens are always encrypted (derived key if unset) |

Everything else (`APP_ENV`, `JWT_SECRET_KEY`, `FRONTEND_URL`, `CORS_ORIGINS`, monitor/retention settings) is set by `render.yaml`.

### Google OAuth (Google Auth Platform)
* **Clients →** Authorized JavaScript origins: `https://mailshield-sih.onrender.com`, `http://localhost:5173`, `http://localhost:8000`; Authorized redirect URIs: `https://mailshield-sih.onrender.com/auth/google/callback`, `http://localhost:8000/auth/google/callback`.
* **Branding →** home page `https://mailshield-sih.onrender.com`, privacy policy `/privacy-policy`, terms `/terms`, authorized domain `mailshield-sih.onrender.com`.
* **Data Access →** scopes `userinfo.email`, `userinfo.profile`, `gmail.readonly`, `gmail.modify`.
* **Audience →** keep *Testing* and add every Gmail that will connect under **Test users** (Gmail scopes are "restricted"; public production requires Google verification + a security assessment).

### Verify
`https://mailshield-sih.onrender.com/api/v1/health` → `"database":"ok","database_engine":"postgresql"`. Then register, connect Gmail, and watch the dashboard's *Real-time Email Threat Monitor*.

## 🌐 Service Access Endpoints

| Service | URL | Description |
|---|---|---|
| **MailShield Web UI** | **[http://localhost:5173](http://localhost:5173)** | SOC Command Dashboard & Investigation Console |
| **Backend REST API** | **[http://localhost:8000](http://localhost:8000)** | Core analysis engine |
| **Interactive API Docs** | **[http://localhost:8000/docs](http://localhost:8000/docs)** | Swagger UI documentation |

---

## 🛡️ HackNorth 2026 Upgrade — MailShield AEGIS (PS 2.3: Agent Firewall)

### Architecture Diagram

```
                        AUTHENTICATED USER (MailShield SPA)
                                        │
                    ┌───────────────────┴───────────────────┐
                    ▼                                       ▼
          Unified Gmail OAuth                     Upload / Attack Lab
     (Minimum scopes; optional send)             (12 Attacks + 10 Legit)
                    │                                       │
                    └───────────────────┬───────────────────┘
                                        ▼
                       ┌─────────────────────────────────┐
                       │   AEGIS CENTRALIZED GUARDIAN    │
                       │ (Deterministic + Semantic Gate) │
                       │  ALLOW  │  REVIEW  │  BLOCK     │
                       │  Fail-Closed · SHA-256 Ledger   │
                       └────────┬───────────────┬────────┘
                                │               │
                 ┌──────────────▼──┐         ┌──▼──────────────┐
                 │    SENTINEL     │         │     HERMES      │
                 │ Threat Intel +  │────────▶│ Native Python   │
                 │ Audio Deepfake  │         │ Read/Search/Send│
                 │ (16kHz / 5s)    │         │ (HITL Gated)    │
                 └─────────────────┘         └─────────────────┘
                                        ▲
                                        │ (Reserved Integration Point)
                                 ┌──────┴──────┐
                                 │    ARGUS    │
                                 │Not Connected│
                                 └─────────────┘
```

### Pre-HackNorth vs. HackNorth 2026 Attribution

| Component | Origin | Purpose |
|---|---|---|
| React 19 + Tailwind SPA, FastAPI backend, Argon2/JWT Auth, PostgreSQL/SQLite DB, Gmail OAuth & real-time poller, Forensic Header/URL/Domain/Scoring Engine, Keras-Lite/scikit-learn ML+NLP models, SHA-256 Hash-Chain Ledger, Isolated Sandbox, GRC/VAPT/SOC Alarms | **Pre-HackNorth (Existing MailShield)** | Core email forensics, user isolation, evidence preservation, and real-time Gmail monitoring |
| `backend/app/aegis/guardian.py` (AEGIS Firewall), `sentinel.py` (SENTINEL Threat Agent), `hermes.py` (HERMES native Read/Search/Send without n8n), `audio_deepfake.py` (`waaaaaaheeeeeeeeeeeed/deepfake_audio_detection` router/service), `collaboration.py`, `attack_lab.py` (PS 2.3 Benchmark & Grinch Log), `llm_client.py` (Qwen/Ollama + Gemini + deterministic fallback), `app/models/aegis.py`, `app/api/v1/aegis.py`, `frontend/src/components/AgentCommandCentre.tsx`, `frontend/src/pages/AttackLabPage.tsx` | **Developed during HackNorth 2026 (PS 2.3)** | Multi-agent collaboration, centralized fail-closed Agent Firewall, audio deepfake integration, live agent timeline, user controls, and Attack Simulation Lab |

### Environment Variables Added for AEGIS

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Local Qwen/Ollama endpoint (laptop demo mode; unreachable from Render cloud) |
| `OLLAMA_MODEL` | `qwen2.5:3b` | Ollama chat model name |
| `AUDIO_DEEPFAKE_ENABLED` | `false` | Enable loading `waaaaaaheeeeeeeeeeeed/deepfake_audio_detection` locally (requires `torch`, `librosa`, `transformers`) |
| `AUDIO_DEEPFAKE_MODEL` | `waaaaaaheeeeeeeeeeeed/deepfake_audio_detection` | Hugging Face model repo or local folder |
| `AUDIO_DEEPFAKE_SERVICE_URL` | `""` | Optional external microservice URL if hosted separately from Render free tier |
| `AUDIO_DEEPFAKE_MAX_CHUNKS` | `6` | Max 5-second 16 kHz segments evaluated per audio attachment |
| `AEGIS_ENABLED` | `true` | Centralized AEGIS Guardian enforcement (mandatory for agent tools) |

### Deployment & Resource Notes

- **Cloud (Render 512 MB Free Tier)**: `render.yaml` and `Dockerfile` run `requirements-prod.txt` (without TensorFlow/PyTorch/Transformers so the container fits in 512 MB RAM). `AUDIO_DEEPFAKE_ENABLED=false` and unreachable local `OLLAMA_BASE_URL` are reported honestly in `/api/v1/aegis/command-centre` and `/api/v1/audio-deepfake/health`, with deterministic rule/ML fallbacks active.
- **Local Laptop Demo Mode**: Install `torch`, `librosa`, and `transformers`, start Ollama (`ollama run qwen2.5:3b`), set `AUDIO_DEEPFAKE_ENABLED=true` in `backend/.env`, and run `python run.py`.

### Remaining Limitations

1. **Audio Deepfake Model**: Truncates/windows audio into 5-second segments at 16 kHz and returns probabilistic confidence scores — not definitive proof of authenticity. Requires PyTorch + librosa + transformers (`AUDIO_DEEPFAKE_ENABLED=true` locally or `AUDIO_DEEPFAKE_SERVICE_URL`).
2. **Local LLM (Ollama / Qwen)**: Render cannot reach `localhost:11434` on a developer laptop; when Ollama and `GEMINI_API_KEY` are absent, HERMES and AEGIS use deterministic fallback drafting and deterministic hard security policies.
3. **ARGUS**: Intentionally marked `NOT CONNECTED` in the Command Centre and blocked by AEGIS until the future File & Web Intelligence agent is implemented.
4. **Gmail Send Scope**: Minimum scopes (`gmail.readonly`, `gmail.modify`) are requested at initial connect; `gmail.send` is requested separately only when the user clicks **Authorize Send**.

---

## 🧪 Testing & Validation

Run the automated end-to-end test suite:
```bash
cd backend && python -m pytest tests -q
```

Run backend unit tests:
```bash
cd backend
pytest tests/unit/
```

Test with included synthetic test emails located in `test_data/synthetic_emails/`:
- `01_legitimate.eml` — Clean corporate newsletter.
- `02_spoofed_sender.eml` — Mismatched From / Reply-To header spoofing.
- `03_phishing.eml` — Credential harvesting with malicious shortlinks.
- `04_credential_harvesting.eml` — Lookalike domain impersonation.
- `05_bec_payment_request.eml` — Business Email Compromise (BEC) wire transfer.
- `06_suspicious_domain.eml` — Punycode / suspicious TLD attack.
- `07_auth_failure.eml` — SPF / DKIM hardfail breakdown.

---

## ⚖️ Legal & Forensic Disclaimer

1. **Probabilistic Scoring**: The forensic risk score is a deterministic indicator calculated from heuristic signals and threat intelligence. It should be corroborated by a qualified SOC analyst before taking destructive containment actions.
2. **Infrastructure Attribution**: Geolocation and IP intelligence represent the observed network routing infrastructure (mail relays, proxies, cloud nodes), not definitive physical proof of the threat actor's location.

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">
  <sub>Developed for Smart India Hackathon (SIH 2026) · MailShield Cybersecurity Platform</sub>
</div>