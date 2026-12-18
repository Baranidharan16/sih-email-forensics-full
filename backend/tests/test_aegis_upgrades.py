"""End-to-end tests for HackNorth 2026 MailShield AEGIS upgrades."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="mailshield-aegis-upgrades-"))
os.environ["DATABASE_URL"] = f"sqlite:///{(_TMP / 'upgrades.db').as_posix()}"
os.environ["UPLOAD_STORAGE_DIR"] = str(_TMP / "evidence")
os.environ["JWT_SECRET_KEY"] = "test-upgrades-secret-" + "x" * 40
os.environ["GMAIL_MONITOR_ENABLED"] = "false"
os.environ["AUDIO_DEEPFAKE_ENABLED"] = "false"
os.environ["GEMINI_API_KEY"] = ""

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402

PW = "Upgr@de-Str0ng!"


@pytest.fixture(scope="module")
def client():
    with TestClient(main.app) as c:
        yield c


def _register(c: TestClient, name: str, email: str) -> dict:
    r = c.post(
        "/api/auth/register",
        json={"name": name, "email": email, "password": PW, "confirm_password": PW},
    )
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_automation_studio_nl_builder_and_conflict_resolution(client: TestClient):
    h1 = _register(client, "User One", "user1-auto@example.com")
    h2 = _register(client, "User Two", "user2-auto@example.com")

    # 1. NL builder produces inactive preview without auto-sending
    r_nl = client.post(
        "/api/v1/aegis/rules/parse-nl",
        headers=h1,
        json={"instruction": "Whenever my HOD sends an email, summarize it and prepare a professional reply. Ask me before sending."},
    )
    assert r_nl.status_code == 200, r_nl.text
    nl = r_nl.json()
    assert nl["sender_category"] == "HOD"
    assert nl["approval_policy"] == "require_approval"
    assert nl["enabled"] is False
    assert "generate_reply" in nl["permitted_actions"]

    # 2. Create verified HOD contact + HOD rule + conflicting lower-priority newsletter ignore rule
    r_ct = client.post(
        "/api/v1/aegis/contacts",
        headers=h1,
        json={"display_name": "Dr. HOD", "email_or_domain": "hod@vit.ac.in", "category": "HOD"},
    )
    assert r_ct.status_code == 201

    r_rule = client.post(
        "/api/v1/aegis/rules",
        headers=h1,
        json={
            "name": "HOD Assistant",
            "priority": 5,
            "sender_category": "HOD",
            "subject_keywords": ["project"],
            "permitted_actions": ["read_email", "summarize_email", "generate_reply", "request_approval"],
            "approval_policy": "require_approval",
            "enabled": True,
        },
    )
    assert r_rule.status_code == 201
    rule_id = r_rule.json()["id"]

    # User 2 must NOT see User 1's rules or contacts
    assert client.get("/api/v1/aegis/rules", headers=h2).json()["rules"] == []
    assert client.get("/api/v1/aegis/contacts", headers=h2).json() == []

    # 3. Evaluate rule matching: verified HOD matches; fake display name from external domain does NOT
    from app.aegis.automation import evaluate_rules_for_email
    from app.database.session import SessionLocal

    db = SessionLocal()
    try:
        from app.models.user import User

        u1 = db.query(User).filter(User.email == "user1-auto@example.com").first()
        matched_real = evaluate_rules_for_email(
            db,
            u1.id,
            sender_address="hod@vit.ac.in",
            sender_name="Dr. HOD",
            subject="Project review",
            body="Please share status.",
        )
        assert matched_real["matched"] is True
        assert matched_real["verified_contact"]["category"] == "HOD"

        spoofed = evaluate_rules_for_email(
            db,
            u1.id,
            sender_address="scammer@evil.xyz",
            sender_name="HOD Department",
            subject="Project review",
            body="I am your HOD.",
        )
        assert spoofed["matched"] is False
    finally:
        db.close()

    # Toggle & delete rule
    assert client.patch(f"/api/v1/aegis/rules/{rule_id}/toggle", headers=h1, json={"enabled": False}).json()["enabled"] is False
    assert client.delete(f"/api/v1/aegis/rules/{rule_id}", headers=h1).status_code == 200


def test_hermes_approval_passport_revocation_on_edit_and_audit_chain(client: TestClient):
    h = _register(client, "Approval User", "approver@example.com")

    # Submit legitimate email via /api/agents/hermes/analyze
    r_an = client.post(
        "/api/agents/hermes/analyze",
        headers=h,
        json={
            "sender": "hr@acmetech.example",
            "subject": "Technical Interview Round 1",
            "body": "Hello, could you confirm your availability for an interview next Tuesday?",
        },
    )
    assert r_an.status_code == 200, r_an.text
    draft_id = r_an.json()["local_aegis"]["id"]

    # Check Human Approval Centre
    q = client.get("/api/v1/aegis/approvals", headers=h).json()["approvals"]
    assert any(a["id"] == draft_id for a in q)

    # Approve with edited body -> issues + consumes single-use passport (Gmail not connected => APPROVED_GMAIL_NOT_CONNECTED)
    r_app = client.post(
        f"/api/v1/aegis/hermes/drafts/{draft_id}/approve",
        headers=h,
        json={"edited_body": "Dear HR team,\n\nThank you for the invitation. I will confirm my exact slot shortly.\n\nBest regards,\nApplicant"},
    )
    assert r_app.status_code == 200, r_app.text
    app_data = r_app.json()
    assert app_data["status"] == "APPROVED_GMAIL_NOT_CONNECTED"
    assert app_data.get("passport_id", "").startswith("aap_")

    # Check permissions & passports
    perms = client.get("/api/v1/aegis/permissions", headers=h).json()
    assert perms["aegis_guardian"]["guardian_workflow_status"] == "UNDER_DEVELOPMENT"
    assert any(p["passport_id"] == app_data["passport_id"] and p["status"] == "CONSUMED" for p in perms["passports"])

    # Verify SHA-256 AEGIS audit chain
    ver = client.get("/api/v1/aegis/audit-ledger/verify", headers=h).json()
    assert ver["verified"] is True, ver


def test_argus_pdf_active_content_and_agent_controls(client: TestClient):
    h = _register(client, "Argus Tester", "argus-tester@example.com")

    # Upload PDF with /JavaScript and /OpenAction markers (treated as inert data)
    fake_pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n"
    r_pdf = client.post(
        "/api/agents/argus/analyze-file",
        headers=h,
        files={"file": ("suspicious_form.pdf", fake_pdf, "application/pdf")},
    )
    assert r_pdf.status_code == 200, r_pdf.text
    d = r_pdf.json()
    assert len(d["file_hash"]) == 64
    assert "PDF_ACTIVE_CONTENT" in d["detected_indicators"]

    # Check persisted ARGUS history
    hist = client.get("/api/v1/aegis/argus/history", headers=h).json()["records"]
    assert len(hist) >= 1 and hist[0]["file_hash"] == d["file_hash"]

    # Agent toggle & self-test
    assert client.post("/api/v1/aegis/agents/AEGIS/toggle", headers=h, json={"enabled": False}).status_code == 403
    assert client.post("/api/v1/aegis/agents/ARGUS/test", headers=h).json()["ok"] is True
    assert client.post("/api/v1/aegis/agents/AEGIS/test", headers=h).json()["ok"] is True
    assert client.post("/api/v1/aegis/agents/HERMES/test", headers=h).json()["ok"] is True

    # Smart Inbox check
    inbox = client.get("/api/v1/aegis/smart-inbox", headers=h).json()["items"]
    assert len(inbox) >= 1
