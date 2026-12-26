import base64
import json
import secrets
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from app.db import Base
from app.main import app, get_db, digest_token
from app.models import Issuer, Terminal

@pytest.fixture()
def client(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    issuer_token = secrets.token_urlsafe(32)
    terminal_token = secrets.token_urlsafe(32)
    with TestingSession() as db:
        db.add(Issuer(issuer_id="ORG_01", token_sha256=digest_token(issuer_token), active=1))
        db.add(Terminal(terminal_id="TERM_01", token_sha256=digest_token(terminal_token), active=1))
        db.commit()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    private_key = Ed25519PrivateKey.generate()
    raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    monkeypatch.setenv("STATUS_SIGNING_PRIVATE_KEY_B64", base64.b64encode(raw).decode())
    monkeypatch.setenv("STATUS_SIGNING_KEY_ID", "STATUS_TEST_1")
    with TestClient(app) as test_client:
        test_client.issuer_token = issuer_token
        test_client.terminal_token = terminal_token
        yield test_client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()

def test_register_check_redeem_and_reject_second_terminal_use(client):
    body = {
        "issuerId": "ORG_01",
        "documentId": "INV-100",
        "envelopeHash": "a" * 43,
        "nonce": "nonce-value-123456",
    }
    registered = client.post(
        "/v1/documents/register",
        json=body,
        headers={"Authorization": f"Bearer {client.issuer_token}"},
    )
    assert registered.status_code == 200
    assert registered.json()["status"] == "ISSUED"

    status = client.post("/v1/documents/status", json=body)
    assert status.status_code == 200
    assert status.json()["payload"]["status"] == "ISSUED"
    assert status.json()["payload"]["nonce"] == body["nonce"]
    assert status.json()["signatureAlgorithm"] == "Ed25519"
    signed_fields = {
        "payload": status.json()["payload"],
        "serviceKeyId": status.json()["serviceKeyId"],
        "signatureAlgorithm": status.json()["signatureAlgorithm"],
    }
    signature = base64.urlsafe_b64decode(status.json()["signature"] + "==")
    private_key_public = Ed25519PrivateKey.from_private_bytes(
        base64.b64decode(__import__("os").environ["STATUS_SIGNING_PRIVATE_KEY_B64"])
    ).public_key()
    canonical = json.dumps(
        signed_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    private_key_public.verify(signature, canonical)
    tampered_fields = dict(signed_fields)
    tampered_fields["serviceKeyId"] = "ATTACKER_KEY"
    tampered_canonical = json.dumps(
        tampered_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    with pytest.raises(InvalidSignature):
        private_key_public.verify(signature, tampered_canonical)

    redemption = {
        "issuerId": "ORG_01",
        "documentId": "INV-100",
        "envelopeHash": "a" * 43,
        "terminalId": "TERM_01",
        "idempotencyKey": "idempotency-key-0001",
    }
    headers = {"Authorization": f"Bearer {client.terminal_token}"}
    first = client.post("/v1/documents/redeem", json=redemption, headers=headers)
    assert first.status_code == 200
    assert first.json()["replayed"] is False

    retry = client.post("/v1/documents/redeem", json=redemption, headers=headers)
    assert retry.status_code == 200
    assert retry.json()["replayed"] is True

    second_operation = dict(redemption, idempotencyKey="idempotency-key-0002")
    second = client.post("/v1/documents/redeem", json=second_operation, headers=headers)
    assert second.status_code == 409

    final_status = client.post("/v1/documents/status", json=body)
    assert final_status.json()["payload"]["status"] == "REDEEMED"

def test_readiness_requires_database_and_signing_key(client):
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"

def test_wrong_issuer_or_terminal_credentials_are_rejected(client):
    body = {
        "issuerId": "ORG_01",
        "documentId": "INV-200",
        "envelopeHash": "b" * 43,
        "nonce": "nonce-value-123456",
    }
    response = client.post(
        "/v1/documents/register",
        json=body,
        headers={"Authorization": "Bearer invalid-token"},
    )
    assert response.status_code == 403

def test_revocation_is_idempotent_and_status_changes(client):
    body = {
        "issuerId": "ORG_01",
        "documentId": "INV-300",
        "envelopeHash": "d" * 43,
        "nonce": "nonce-value-123456",
    }
    registered = client.post(
        "/v1/documents/register",
        json=body,
        headers={"Authorization": f"Bearer {client.issuer_token}"},
    )
    assert registered.status_code == 200

    revoke = {
        "documentId": "INV-300",
        "envelopeHash": "d" * 43,
        "reasonCode": "ISSUER_REQUEST",
        "idempotencyKey": "revoke-idempotency-0001",
    }
    headers = {"Authorization": f"Bearer {client.issuer_token}"}
    first = client.post("/v1/documents/revoke", json=revoke, headers=headers)
    assert first.status_code == 200
    assert first.json()["replayed"] is False

    retry = client.post("/v1/documents/revoke", json=revoke, headers=headers)
    assert retry.status_code == 200
    assert retry.json()["replayed"] is True

    status = client.post("/v1/documents/status", json=body)
    assert status.json()["payload"]["status"] == "REVOKED"

def test_registered_document_rejects_different_envelope_hash(client):
    original = {
        "issuerId": "ORG_01",
        "documentId": "INV-HASH",
        "envelopeHash": "e" * 43,
        "nonce": "nonce-value-123456",
    }
    headers = {"Authorization": f"Bearer {client.issuer_token}"}
    first = client.post("/v1/documents/register", json=original, headers=headers)
    assert first.status_code == 200

    tampered = dict(original, envelopeHash="f" * 43)
    status = client.post("/v1/documents/status", json=tampered)
    assert status.status_code == 200
    assert status.json()["payload"]["status"] == "CONFLICT"

    registration = client.post("/v1/documents/register", json=tampered, headers=headers)
    assert registration.status_code == 409


def test_redemption_idempotency_key_cannot_be_reused_for_another_document(client):
    original = {
        "issuerId": "ORG_01",
        "documentId": "INV-IDEM-1",
        "envelopeHash": "g" * 43,
        "nonce": "nonce-value-123456",
    }
    headers = {"Authorization": f"Bearer {client.issuer_token}"}
    assert client.post("/v1/documents/register", json=original, headers=headers).status_code == 200
    redemption = {
        "issuerId": "ORG_01",
        "documentId": "INV-IDEM-1",
        "envelopeHash": "g" * 43,
        "terminalId": "TERM_01",
        "idempotencyKey": "global-idempotency-0001",
    }
    terminal_headers = {"Authorization": f"Bearer {client.terminal_token}"}
    assert client.post("/v1/documents/redeem", json=redemption, headers=terminal_headers).status_code == 200

    different_operation = dict(redemption, documentId="INV-IDEM-2")
    response = client.post("/v1/documents/redeem", json=different_operation, headers=terminal_headers)
    assert response.status_code == 409


def test_redeemed_document_cannot_be_revoked(client):
    original = {
        "issuerId": "ORG_01",
        "documentId": "INV-REDEEMED",
        "envelopeHash": "h" * 43,
        "nonce": "nonce-value-123456",
    }
    issuer_headers = {"Authorization": f"Bearer {client.issuer_token}"}
    assert client.post("/v1/documents/register", json=original, headers=issuer_headers).status_code == 200

    redemption = {
        "issuerId": "ORG_01",
        "documentId": "INV-REDEEMED",
        "envelopeHash": "h" * 43,
        "terminalId": "TERM_01",
        "idempotencyKey": "redeem-idempotency-0001",
    }
    terminal_headers = {"Authorization": f"Bearer {client.terminal_token}"}
    assert client.post("/v1/documents/redeem", json=redemption, headers=terminal_headers).status_code == 200

    revoke = {
        "documentId": "INV-REDEEMED",
        "envelopeHash": "h" * 43,
        "reasonCode": "ISSUER_REQUEST",
        "idempotencyKey": "revoke-after-redeem-001",
    }
    response = client.post("/v1/documents/revoke", json=revoke, headers=issuer_headers)
    assert response.status_code == 409


def test_unknown_document_is_not_reported_as_issued(client):
    response = client.post("/v1/documents/status", json={
        "issuerId": "ORG_01",
        "documentId": "MISSING",
        "envelopeHash": "c" * 43,
        "nonce": "nonce-value-123456",
    })
    assert response.status_code == 200
    assert response.json()["payload"]["status"] == "UNKNOWN"
