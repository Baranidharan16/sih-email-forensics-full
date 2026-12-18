"""Automation Studio Engine & Natural Language Automation Builder for MailShield AEGIS.

Evaluates user-defined no-code email automation rules with:
  - Priority ordering (lower integer = higher priority)
  - Verified TrustedContact binding (never trusts unverified category claims in emails)
  - Deterministic conflict resolution (most restrictive approval/ignore policy wins)
  - Natural language instruction parser that keeps user instructions strictly separated
    from untrusted email data and never invents availability or enables auto-send by default.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.aegis.llm_client import generate_json_with_llm
from app.models.aegis import (
    RULE_PERMITTED_ACTIONS,
    SENDER_CATEGORIES,
    AutomationRule,
    TrustedContact,
)

# Restrictiveness order (higher = more restrictive)
_APPROVAL_RANK = {
    "auto_send_if_trusted": 1,
    "require_approval": 2,
    "draft_only": 3,
    "no_reply": 4,
}


def resolve_verified_sender_category(
    db: Session,
    user_id: str,
    sender_address: str,
) -> Optional[TrustedContact]:
    """Match sender address against user-configured verified TrustedContact entries only."""
    addr = (sender_address or "").strip().lower()
    if not addr or "@" not in addr:
        return None
    domain = addr.rsplit("@", 1)[-1]
    contacts = (
        db.query(TrustedContact)
        .filter(TrustedContact.user_id == user_id, TrustedContact.verified == True)  # noqa: E712
        .all()
    )
    # Prefer exact email match over domain match
    for c in contacts:
        val = (c.email_or_domain or "").strip().lower().lstrip("@")
        if val == addr:
            return c
    for c in contacts:
        val = (c.email_or_domain or "").strip().lower().lstrip("@")
        if "@" not in val and val and (domain == val or domain.endswith(f".{val}")):
            return c
    return None


def _rule_matches_email(
    rule: AutomationRule,
    *,
    sender_address: str,
    sender_name: str,
    verified_contact: Optional[TrustedContact],
    subject: str,
    body: str,
) -> bool:
    addr = (sender_address or "").strip().lower()
    domain = addr.rsplit("@", 1)[-1] if "@" in addr else ""
    subj_l = (subject or "").lower()
    body_l = (body or "").lower()
    combined = f"{subj_l}\n{body_l}"

    # 1. Sender address/domain constraint (if specified)
    target = (rule.sender_address_or_domain or "").strip().lower()
    if target:
        clean_t = target.lstrip("@")
        if "@" in clean_t:
            if addr != clean_t:
                return False
        else:
            if domain != clean_t and not domain.endswith(f".{clean_t}"):
                return False

    # 2. Sender category constraint (ONLY matches verified TrustedContact, NEVER email claims!)
    cat = (rule.sender_category or "").strip()
    if cat and cat != "Any" and cat != "Custom contact":
        if not verified_contact or verified_contact.category.lower() != cat.lower():
            return False
    elif cat == "Custom contact" and not target and rule.sender_name:
        if not verified_contact or rule.sender_name.lower() not in (verified_contact.display_name or "").lower():
            return False

    # 3. Subject keywords (any keyword matches if provided)
    keywords = [str(k).strip().lower() for k in (rule.subject_keywords or []) if str(k).strip()]
    if keywords:
        if not any(kw in subj_l or kw in body_l for kw in keywords):
            return False

    # 4. Content conditions (all specified conditions must match)
    conditions = [str(c).strip().lower() for c in (rule.content_conditions or []) if str(c).strip()]
    for cond in conditions:
        if cond == "newsletter_or_automated":
            if not any(w in combined or w in addr for w in ("unsubscribe", "newsletter", "no-reply", "noreply", "automated notification", "do not reply")):
                return False
        elif cond not in combined:
            return False

    # Must have at least one matching criterion so an empty rule doesn't match everything accidentally
    if not target and (not cat or cat == "Custom contact") and not keywords and not conditions:
        return False

    return True


def evaluate_rules_for_email(
    db: Session,
    user_id: str,
    *,
    sender_address: str,
    sender_name: str,
    subject: str,
    body: str,
    sentinel_verdict: str = "Safe",
) -> Dict[str, Any]:
    """Evaluate all enabled rules for a user and resolve conflicts deterministically."""
    verified_contact = resolve_verified_sender_category(db, user_id, sender_address)
    rules = (
        db.query(AutomationRule)
        .filter(AutomationRule.user_id == user_id, AutomationRule.enabled == True)  # noqa: E712
        .order_by(AutomationRule.priority.asc(), AutomationRule.created_at.asc())
        .all()
    )

    matched: List[AutomationRule] = []
    for r in rules:
        if _rule_matches_email(
            r,
            sender_address=sender_address,
            sender_name=sender_name,
            verified_contact=verified_contact,
            subject=subject,
            body=body,
        ):
            matched.append(r)

    if not matched:
        return {
            "matched": False,
            "matched_rules": [],
            "primary_rule": None,
            "verified_contact": {
                "id": verified_contact.id,
                "display_name": verified_contact.display_name,
                "category": verified_contact.category,
                "email_or_domain": verified_contact.email_or_domain,
            }
            if verified_contact
            else None,
            "effective_actions": [],
            "approval_policy": "require_approval",
            "conflicts_detected": [],
        }

    # Merge safe actions & detect conflicts across matching rules
    merged_actions: List[str] = []
    policies: List[str] = []
    for r in matched:
        for act in (r.permitted_actions or []):
            if act in RULE_PERMITTED_ACTIONS and act not in merged_actions:
                merged_actions.append(act)
        policies.append(r.approval_policy or "require_approval")

    conflicts: List[str] = []
    if "ignore_email" in merged_actions and any(a in merged_actions for a in ("generate_reply", "send_approved_reply")):
        conflicts.append("Conflicting actions: ignore_email overrides reply generation/sending.")
        merged_actions = [a for a in merged_actions if a not in ("generate_reply", "send_approved_reply", "request_approval")]

    if "flag_suspicious" in merged_actions or (sentinel_verdict or "").lower() == "dangerous":
        if any(a in merged_actions for a in ("generate_reply", "send_approved_reply")):
            conflicts.append("Safety override: suspicious/dangerous flag blocks reply actions.")
        merged_actions = [a for a in merged_actions if a not in ("generate_reply", "send_approved_reply")]

    if len(set(policies)) > 1:
        conflicts.append(f"Multiple approval policies matched ({', '.join(sorted(set(policies)))}); applied most restrictive policy.")

    # Pick most restrictive policy
    effective_policy = max(policies, key=lambda p: _APPROVAL_RANK.get(p, 2))
    if "ignore_email" in merged_actions or "no_reply" == effective_policy:
        effective_policy = "no_reply"

    primary = matched[0]
    return {
        "matched": True,
        "matched_rules": [{"id": r.id, "name": r.name, "priority": r.priority, "approval_policy": r.approval_policy} for r in matched],
        "primary_rule": {
            "id": primary.id,
            "name": primary.name,
            "priority": primary.priority,
            "sender_category": primary.sender_category,
            "approval_policy": effective_policy,
        },
        "verified_contact": {
            "id": verified_contact.id,
            "display_name": verified_contact.display_name,
            "category": verified_contact.category,
            "email_or_domain": verified_contact.email_or_domain,
        }
        if verified_contact
        else None,
        "effective_actions": merged_actions,
        "approval_policy": effective_policy,
        "conflicts_detected": conflicts,
    }


def _deterministic_nl_parse(instruction: str) -> Dict[str, Any]:
    """Deterministic parser for natural-language automation instructions."""
    text = (instruction or "").strip()
    low = text.lower()

    # Sender category detection
    category = "Custom contact"
    cat_map = [
        ("HOD", r"\bhod\b|head of department"),
        ("HR", r"\bhr\b|human resources|recruiter|recruitment"),
        ("Placement officer", r"\bplacement\b|cdc"),
        ("Faculty", r"\bfaculty\b|professor|prof\.|advisor|lecturer"),
        ("Manager", r"\bmanager\b|lead|supervisor"),
        ("Customer", r"\bcustomer\b|client"),
        ("Family", r"\bfamily\b|parent|brother|sister"),
    ]
    for cname, pat in cat_map:
        if re.search(pat, low):
            category = cname
            break

    # Extract explicit email/domain if mentioned
    email_match = re.search(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", text)
    domain_match = re.search(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", text)
    sender_addr = email_match.group(1).lower() if email_match else (domain_match.group(1).lower() if domain_match else "")

    # Subject keywords
    keywords: List[str] = []
    for kw in ("interview", "recruitment", "placement", "internship", "project", "assignment", "meeting", "exam", "urgent", "invoice", "newsletter"):
        if kw in low:
            keywords.append(kw)

    conditions: List[str] = []
    if any(w in low for w in ("newsletter", "promotional", "automated notification", "digest")):
        conditions.append("newsletter_or_automated")

    actions: List[str] = ["read_email", "request_sentinel"]
    if any(w in low for w in ("ignore", "skip", "mute", "filter out")):
        actions.append("ignore_email")
    if any(w in low for w in ("summar", "brief", "digest")):
        actions.append("summarize_email")
    if any(w in low for w in ("notify", "alert", "ping", "immediately")):
        actions.append("notify_user")
    if any(w in low for w in ("reply", "respond", "draft", "availability", "confirm")):
        actions.extend(["generate_reply", "request_approval"])
    if any(w in low for w in ("attachment", "link", "url", "file", "argus")):
        actions.append("request_argus")
    if any(w in low for w in ("suspicious", "flag", "phish")):
        actions.append("flag_suspicious")

    # Deduplicate preserving order
    actions = list(dict.fromkeys(actions))

    # Safety: never auto-send by default, especially for availability/commitments
    if "ignore_email" in actions and "generate_reply" not in actions:
        approval_policy = "no_reply"
    else:
        approval_policy = "require_approval"

    rule_name = f"{category} Automation"
    if "interview" in keywords or "recruitment" in keywords:
        rule_name = f"{category} Interview Assistant"
    elif "newsletter" in keywords or "newsletter_or_automated" in conditions:
        rule_name = "Newsletter Filter"
    elif category != "Custom contact":
        rule_name = f"{category} Email Assistant"

    safety_notes = [
        "Stored separately from untrusted email content as an authenticated user rule.",
        "Human approval is required before any email is sent; the AI will not invent your availability or commitments.",
    ]
    if category != "Custom contact" and not sender_addr:
        safety_notes.append(f"Configure your verified {category} address in Trusted Contacts — MailShield never trusts unverified claims in incoming emails.")

    return {
        "name": rule_name,
        "description": f"Generated from user instruction: {text[:180]}",
        "rule_type": "natural_language",
        "nl_instruction": text,
        "priority": 10,
        "sender_name": "",
        "sender_address_or_domain": sender_addr,
        "sender_category": category if category in SENDER_CATEGORIES else "Custom contact",
        "subject_keywords": keywords,
        "content_conditions": conditions,
        "trigger_type": "new_email",
        "permitted_actions": actions,
        "approval_policy": approval_policy,
        "schedule": "realtime",
        "enabled": False,  # Preview first; user confirms to activate
        "safety_notes": safety_notes,
    }


async def parse_natural_language_rule(instruction: str) -> Dict[str, Any]:
    """Convert an authenticated user's natural-language instruction into a structured rule preview."""
    det = _deterministic_nl_parse(instruction)
    sys_p = (
        "Convert the authenticated user's email automation instruction into a strict JSON rule schema. "
        "NEVER enable automatic sending without approval. NEVER invent availability or commitments. "
        f"sender_category must be one of {SENDER_CATEGORIES}. "
        f"permitted_actions must be a subset of {RULE_PERMITTED_ACTIONS}. "
        "approval_policy must be 'require_approval', 'draft_only', or 'no_reply'. "
        "Return JSON with keys: name, sender_category, sender_address_or_domain, subject_keywords (array), "
        "content_conditions (array), permitted_actions (array), approval_policy, schedule."
    )
    llm_res = await generate_json_with_llm(sys_p, instruction[:1000], prefer_ollama=True, timeout_s=8.0)
    if llm_res.get("ok") and isinstance(llm_res.get("data"), dict):
        d = llm_res["data"]
        if d.get("name"):
            det["name"] = str(d["name"])[:120]
        if d.get("sender_category") in SENDER_CATEGORIES:
            det["sender_category"] = d["sender_category"]
        if isinstance(d.get("subject_keywords"), list):
            merged_kw = list(dict.fromkeys([str(x).strip().lower() for x in d["subject_keywords"] if str(x).strip()] + det["subject_keywords"]))
            det["subject_keywords"] = merged_kw[:12]
        if isinstance(d.get("permitted_actions"), list):
            valid_acts = [str(a) for a in d["permitted_actions"] if str(a) in RULE_PERMITTED_ACTIONS]
            if valid_acts:
                det["permitted_actions"] = list(dict.fromkeys(valid_acts))
        if d.get("approval_policy") in ("require_approval", "draft_only", "no_reply"):
            det["approval_policy"] = d["approval_policy"]
        det["parser_engine"] = llm_res.get("engine", "llm")
    else:
        det["parser_engine"] = "deterministic_nl_parser"
    return det
