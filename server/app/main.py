import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from typing import Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .db import Base, SessionLocal, engine
from .models import AuditEvent, Document, Issuer, Redemption, Terminal

app = FastAPI(title="Authentic Guard Status Service", version="0.1.0")
Base.metadata.create_all(bind=engine)

def now():
    return datetime.now(timezone.utc)

def digest_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def bearer(value: str | None) -> str:
    if not value or not value.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer token required")
    return value[7:].strip()

def authenticate_issuer(authorization: str | None, db: Session) -> Issuer:
    token = bearer(authorization)
    issuer = db.scalar(select(Issuer).where(Issuer.token_sha256 == digest_token(token), Issuer.active == 1))
    if issuer is None:
        raise HTTPException(status_code=403, detail="Issuer token invalid or inactive")
    return issuer

def authenticate_terminal(authorization: str | None, db: Session) -> Terminal:
    token = bearer(authorization)
    terminal = db.scalar(select(Terminal).where(Terminal.token_sha256 == digest_token(token), Terminal.active == 1))
    if terminal is None:
        raise HTTPException(status_code=403, detail="Terminal token invalid or inactive")
    return terminal

def service_signing_key() -> Ed25519PrivateKey:
    encoded = os.getenv("STATUS_SIGNING_PRIVATE_KEY_B64")
    if not encoded:
        raise RuntimeError("STATUS_SIGNING_PRIVATE_KEY_B64 is not configured")
    raw = base64.b64decode(encoded, validate=True)
    return Ed25519PrivateKey.from_private_bytes(raw)

def signed_response(payload: dict) -> dict:
    key = service_signing_key()
    signed_fields = {
        "payload": payload,
        "serviceKeyId": os.getenv("STATUS_SIGNING_KEY_ID", "STATUS_KEY_1"),
        "signatureAlgorithm": "Ed25519",
    }
    canonical = json.dumps(
        signed_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    signature = key.sign(canonical)
    return {
        **signed_fields,
        "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode(),
    }

class StatusRequest(BaseModel):
    issuerId: str = Field(min_length=1, max_length=64)
    documentId: str = Field(min_length=1, max_length=128)
    envelopeHash: str = Field(min_length=32, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")
    nonce: str = Field(min_length=16, max_length=128)

class RedeemRequest(BaseModel):
    issuerId: str = Field(min_length=1, max_length=64)
    documentId: str = Field(min_length=1, max_length=128)
    envelopeHash: str = Field(min_length=32, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")
    terminalId: str = Field(min_length=1, max_length=64)
    idempotencyKey: str = Field(min_length=16, max_length=128)

class RevokeRequest(BaseModel):
    documentId: str = Field(min_length=1, max_length=128)
    envelopeHash: str = Field(min_length=32, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")
    reasonCode: str = Field(min_length=2, max_length=48)
    idempotencyKey: str = Field(min_length=16, max_length=128)

@app.get("/health")
def health():
    return {"service": "authentic-guard-status", "status": "ok"}

@app.get("/ready")
def readiness(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        service_signing_key()
    except Exception:
        raise HTTPException(status_code=503, detail="Service dependencies are not ready")
    return {"service": "authentic-guard-status", "status": "ready"}

@app.post("/v1/documents/status")
def document_status(body: StatusRequest, db: Session = Depends(get_db)):
    doc = db.scalar(select(Document).where(
        Document.issuer_id == body.issuerId,
        Document.document_id == body.documentId
    ))
    if doc is None:
        status = "UNKNOWN"
    elif not secrets.compare_digest(doc.envelope_hash, body.envelopeHash):
        status = "CONFLICT"
    else:
        status = doc.state
    payload = {
        "status": status,
        "issuerId": body.issuerId,
        "documentId": body.documentId,
        "envelopeHash": body.envelopeHash,
        "checkedAt": now().isoformat(),
        "nonce": body.nonce,
    }
    try:
        return signed_response(payload)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))

@app.post("/v1/documents/register")
def register_document(body: StatusRequest, authorization: str | None = Header(default=None),
                      db: Session = Depends(get_db)):
    issuer = authenticate_issuer(authorization, db)
    if issuer.issuer_id != body.issuerId:
        raise HTTPException(status_code=403, detail="Token is not authorized for this issuer")
    current = now()
    doc = db.scalar(select(Document).where(
        Document.issuer_id == body.issuerId, Document.document_id == body.documentId
    ))
    if doc is not None:
        if doc.envelope_hash != body.envelopeHash:
            raise HTTPException(status_code=409, detail="Document identifier already registered with a different hash")
        return {"status": doc.state, "created": False}
    db.add(Document(issuer_id=body.issuerId, document_id=body.documentId,
                    envelope_hash=body.envelopeHash, state="ISSUED",
                    created_at=current, changed_at=current))
    db.add(AuditEvent(issuer_id=body.issuerId, document_id=body.documentId,
                      event_type="REGISTERED", actor_id=body.issuerId,
                      event_time=current, details=""))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Concurrent registration conflict")
    return {"status": "ISSUED", "created": True}

@app.post("/v1/documents/redeem")
def redeem_document(body: RedeemRequest, authorization: str | None = Header(default=None),
                    db: Session = Depends(get_db)):
    terminal = authenticate_terminal(authorization, db)
    if terminal.terminal_id != body.terminalId:
        raise HTTPException(status_code=403, detail="Token is not authorized for this terminal")
    previous = db.scalar(select(Redemption).where(Redemption.idempotency_key == body.idempotencyKey))
    if previous is not None:
        if (previous.issuer_id, previous.document_id, previous.envelope_hash, previous.terminal_id) != (
            body.issuerId, body.documentId, body.envelopeHash, body.terminalId
        ):
            raise HTTPException(status_code=409, detail="Idempotency key reused for a different operation")
        return {"status": "REDEEMED", "replayed": True, "redeemedAt": previous.redeemed_at.isoformat()}
    doc = db.scalar(select(Document).where(
        Document.issuer_id == body.issuerId, Document.document_id == body.documentId
    ).with_for_update())
    if doc is None:
        raise HTTPException(status_code=404, detail="Document is not registered")
    if not secrets.compare_digest(doc.envelope_hash, body.envelopeHash):
        raise HTTPException(status_code=409, detail="Envelope hash conflict")
    if doc.state == "REVOKED":
        raise HTTPException(status_code=409, detail="Document is revoked")
    if doc.state == "REDEEMED":
        raise HTTPException(status_code=409, detail="ALREADY_REDEEMED")
    current = now()
    doc.state = "REDEEMED"
    doc.changed_at = current
    db.add(Redemption(issuer_id=body.issuerId, document_id=body.documentId,
                      envelope_hash=body.envelopeHash, terminal_id=body.terminalId,
                      idempotency_key=body.idempotencyKey, redeemed_at=current))
    db.add(AuditEvent(issuer_id=body.issuerId, document_id=body.documentId,
                      event_type="REDEEMED", actor_id=terminal.terminal_id,
                      event_time=current, details=""))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="ALREADY_REDEEMED_OR_DUPLICATE_REQUEST")
    return {"status": "REDEEMED", "replayed": False, "redeemedAt": current.isoformat()}

@app.post("/v1/documents/revoke")
def revoke_document(body: RevokeRequest, authorization: str | None = Header(default=None),
                    db: Session = Depends(get_db)):
    issuer = authenticate_issuer(authorization, db)
    doc = db.scalar(select(Document).where(
        Document.issuer_id == issuer.issuer_id, Document.document_id == body.documentId
    ).with_for_update())
    if doc is None:
        raise HTTPException(status_code=404, detail="Document is not registered")
    if not secrets.compare_digest(doc.envelope_hash, body.envelopeHash):
        raise HTTPException(status_code=409, detail="Envelope hash conflict")
    if doc.state == "REDEEMED":
        raise HTTPException(status_code=409, detail="Redeemed documents cannot be silently revoked")
    previous_event = db.scalar(select(AuditEvent).where(
        AuditEvent.idempotency_key == body.idempotencyKey
    ))
    if previous_event is not None:
        if (previous_event.issuer_id, previous_event.document_id, previous_event.event_type) != (
            issuer.issuer_id, body.documentId, "REVOKED"
        ):
            raise HTTPException(status_code=409, detail="Idempotency key reused for a different operation")
        return {"status": "REVOKED", "replayed": True, "changedAt": previous_event.event_time.isoformat()}

    current = now()
    doc.state = "REVOKED"
    doc.changed_at = current
    db.add(AuditEvent(issuer_id=issuer.issuer_id, document_id=body.documentId,
                      event_type="REVOKED", actor_id=issuer.issuer_id,
                      event_time=current, details=body.reasonCode,
                      idempotency_key=body.idempotencyKey))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Duplicate or conflicting revocation request")
    return {"status": "REVOKED", "replayed": False, "changedAt": current.isoformat()}
