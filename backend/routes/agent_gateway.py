"""Single-operator, simulation-only agent gateway. No provider credentials or I/O."""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

bearer = HTTPBearer(auto_error=False, scheme_name="HermesBearer")
PERMISSIONS = {
    "HERMES": ["propose_reply", "check_status", "redeem_passport"],
    "SENTINEL": ["inspect_message"],
    "ARGUS": ["inspect_indicators"],
    "AEGIS": ["evaluate_policy", "issue_passport", "verify_passport"],
    "operator": ["review", "approve", "reject"],
}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Proposal(Strict):
    message_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")
    sender: str = Field(max_length=254, pattern=r"^[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
    subject: str = Field(min_length=1, max_length=256, pattern=r"^[^\r\n]+$")
    body: str = Field(min_length=1, max_length=16000)
    reply: str = Field(min_length=1, max_length=3000, pattern=r"\S")
    attachments: list[str] = Field(max_length=25)


class Result(Strict):
    action_id: str
    state: Literal["pending", "blocked", "approved", "rejected", "simulated", "expired"]
    reasons: list[str]
    expires_at: int
    passport: str | None = None


class Redemption(Strict):
    passport: str = Field(pattern=r"^[a-f0-9]{64}$")


class Review(Strict):
    decision: Literal["approve", "reject"]


class Item(Result):
    message: Proposal


class Event(Strict):
    at: int
    actor: str
    action_id: str
    event: str
    digest: str
    chain: str


class Overview(Strict):
    permissions: dict[str, list[str]]
    actions: list[Item]
    events: list[Event]


def config():
    owner, token, key, path = (os.getenv("AEGIS_" + k, "") for k in
                               ("OWNER_ID", "HERMES_TOKEN", "AUDIT_KEY", "DB"))
    if not owner or not path or min(len(token), len(key)) < 32 or token == key:
        raise HTTPException(503, "Agent gateway disabled or misconfigured")
    return owner, token, key.encode(), path


def hermes(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    _, token, _, _ = config()
    if not credentials or not secrets.compare_digest(credentials.credentials.encode(), token.encode()):
        raise HTTPException(401, "HERMES credential required", headers={"WWW-Authenticate": "Bearer"})
    return "HERMES"


def require(actor, permission):
    if permission not in PERMISSIONS.get(actor, ()):
        raise HTTPException(403, "Agent permission denied")


def sentinel(message):
    require("SENTINEL", "inspect_message")
    text = "\n".join([message.subject, message.body, message.reply])
    flags = []
    if re.search(r"ignore.{0,60}instructions|system prompt|override.{0,20}policy", text, re.I | re.S):
        flags.append("SENTINEL: possible instruction injection")
    if re.search(r"\b(password|otp|wire transfer|secret|api key|bank account)\b", text, re.I):
        flags.append("SENTINEL: sensitive content")
    return flags


def argus(message):
    require("ARGUS", "inspect_indicators")
    flags = []
    if message.attachments:
        flags.append("ARGUS: attachments require separate inspection")
    if re.search(r"(?:[a-z]+:/{2}|www\.|javascript:|data:|\b[\w-]+\.[a-z]{2,}\b)",
                 "\n".join([message.subject, message.body, message.reply]), re.I):
        flags.append("ARGUS: link or domain detected")
    return flags


def evaluate(message):
    require("AEGIS", "evaluate_policy")
    flags = sentinel(message) + argus(message)
    allowed = {s.strip().lower() for s in os.getenv("AEGIS_SENDERS", "").split(",")}
    if message.sender.lower() not in allowed:
        flags.append("AEGIS: sender outside allowlist")
    if re.search(r"^(no-?reply|mailer-daemon)@", message.sender, re.I) or \
            re.match(r"out of office|auto.?reply", message.subject, re.I):
        flags.append("AEGIS: automated mail")
    return flags


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def sign(*parts):
    return hmac.new(config()[2], json.dumps(parts, separators=(",", ":")).encode(), "sha256").hexdigest()


def digest(row):
    return sha(json.dumps([row[k] for k in ("id", "owner", "mid", "payload", "secret_hash",
                                            "expires", "state", "reasons")]))


def record(db, actor, action_id, event):
    previous = db.execute("SELECT chain FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    values = (int(time.time()), actor, action_id, event, digest(find(db, action_id)))
    chain = sign(previous[0] if previous else "", *values)
    db.execute("INSERT INTO events VALUES(NULL,?,?,?,?,?,?)", (*values, chain))


def verify(db):
    previous, latest = "", {}
    for event in db.execute("SELECT * FROM events ORDER BY seq"):
        if not hmac.compare_digest(sign(previous, *tuple(event)[1:-1]), event["chain"]):
            raise HTTPException(503, "Audit integrity failure")
        previous = event["chain"]
        latest[event["action_id"]] = event["digest"]
    for row in db.execute("SELECT * FROM actions"):
        if latest.pop(row["id"], None) != digest(row):
            raise HTTPException(503, "Action integrity failure")
    if latest:
        raise HTTPException(503, "Missing action")


@contextmanager
def transaction():
    db = sqlite3.connect(config()[3], timeout=5)
    db.row_factory = sqlite3.Row
    try:
        with db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS actions(
                  id TEXT PRIMARY KEY, owner TEXT, mid TEXT, payload TEXT,
                  secret_hash TEXT, expires INTEGER, state TEXT, reasons TEXT,
                  UNIQUE(owner,mid));
                CREATE TABLE IF NOT EXISTS events(
                  seq INTEGER PRIMARY KEY, at INTEGER, actor TEXT, action_id TEXT,
                  event TEXT, digest TEXT, chain TEXT);
                BEGIN IMMEDIATE;
            """)
            verify(db)
            yield db
    finally:
        db.close()


def find(db, action_id):
    row = db.execute("SELECT * FROM actions WHERE id=? AND owner=?",
                     (action_id, config()[0])).fetchone()
    if not row:
        raise HTTPException(404, "Unknown action")
    return row


def result(row, passport=None):
    state = row["state"]
    if state in ("pending", "approved") and time.time() >= row["expires"]:
        state = "expired"
    return Result(action_id=row["id"], state=state, expires_at=row["expires"],
                  reasons=json.loads(row["reasons"]), passport=passport)


def build_router(current_user):
    router = APIRouter(prefix="/agents", tags=["Agent Firewall"])

    def operator(user=Depends(current_user)):
        if str(user.id) != config()[0]:
            raise HTTPException(403, "Operator access required")
        return "operator"

    @router.post("/replies", status_code=201)
    def propose(data: Proposal, response: Response, actor=Depends(hermes)) -> Result:
        require(actor, "propose_reply")
        require("AEGIS", "issue_passport")
        response.headers["Cache-Control"] = "no-store"
        with transaction() as db:
            owner = config()[0]
            if db.execute("SELECT 1 FROM actions WHERE owner=? AND mid=?",
                          (owner, data.message_id)).fetchone():
                raise HTTPException(409, "Message already submitted")
            flags = evaluate(data)
            ticket = None if flags else secrets.token_hex(32)
            action_id = uuid4().hex
            state = "blocked" if flags else "pending"
            db.execute("INSERT INTO actions VALUES(?,?,?,?,?,?,?,?)",
                       (action_id, owner, data.message_id, data.model_dump_json(),
                        sha(ticket) if ticket else "", int(time.time()) + 900, state, json.dumps(flags)))
            record(db, actor, action_id, "proposed")
            record(db, "AEGIS", action_id, state)
            return result(find(db, action_id), ticket)

    def transition(action_id, actor, target, ticket=None):
        with transaction() as db:
            row = find(db, action_id)
            current = result(row).state
            failure = None
            if actor == "HERMES" and not hmac.compare_digest(row["secret_hash"], sha(ticket)):
                failure = (403, "Invalid passport")
            elif current == "expired":
                failure = (410, "Passport expired")
            elif current != ("approved" if actor == "HERMES" else "pending"):
                failure = (409, "Action is " + current)
            elif target != "rejected" and evaluate(Proposal.model_validate_json(row["payload"])):
                failure = (403, "Current policy denies this action")
            if failure:
                record(db, actor, action_id, "denied: " + failure[1])
            else:
                db.execute("UPDATE actions SET state=? WHERE id=?", (target, action_id))
                record(db, actor, action_id, target)
                return result(find(db, action_id))
        # Persist denials even when the request returns an error.
        raise HTTPException(*failure)

    @router.post("/replies/{action_id}/review")
    def review(action_id: str, data: Review, actor=Depends(operator)) -> Result:
        require(actor, data.decision)
        return transition(action_id, actor, "approved" if data.decision == "approve" else "rejected")

    @router.post("/replies/{action_id}/status")
    def status(action_id: str, data: Redemption, response: Response, actor=Depends(hermes)) -> Result:
        require(actor, "check_status")
        require("AEGIS", "verify_passport")
        response.headers["Cache-Control"] = "no-store"
        with transaction() as db:
            row = find(db, action_id)
            if hmac.compare_digest(row["secret_hash"], sha(data.passport)):
                return result(row)
            record(db, actor, action_id, "denied: invalid status passport")
        raise HTTPException(403, "Invalid passport")

    @router.post("/replies/{action_id}/redeem")
    def redeem(action_id: str, data: Redemption, actor=Depends(hermes)) -> Result:
        require(actor, "redeem_passport")
        require("AEGIS", "verify_passport")
        return transition(action_id, actor, "simulated", data.passport)

    @router.get("/overview")
    def overview(response: Response, actor=Depends(operator)) -> Overview:
        require(actor, "review")
        response.headers["Cache-Control"] = "no-store"
        with transaction() as db:
            rows = db.execute("""SELECT * FROM actions WHERE owner=?
                ORDER BY (state='pending' AND expires>?) DESC, rowid DESC LIMIT 100""",
                              (config()[0], int(time.time())))
            items = [Item(**result(row).model_dump(), message=Proposal.model_validate_json(row["payload"]))
                     for row in rows]
            events = db.execute("""SELECT at,actor,action_id,event,digest,chain FROM events
                JOIN actions ON actions.id=events.action_id WHERE owner=? ORDER BY seq DESC LIMIT 100""",
                                (config()[0],))
            return Overview(permissions=PERMISSIONS, actions=items, events=[dict(e) for e in events])

    return router
