import base64
import hashlib
import json
import secrets

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.main import app, get_db, digest_token
from app.models import Issuer, IssuerKey, Terminal, TerminalIssuer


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
    issuer_private_key = ec.generate_private_key(ec.SECP256R1())
    issuer_public_pem = issuer_private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    with TestingSession() as db:
        db.add(Issuer(issuer_id="ORG_01", token_sha256=digest_token(issuer_token), active=1))
        db.add(IssuerKey(issuer_id="ORG_01", key_id="ISSUER_KEY_1",
                         public_key_pem=issuer_public_pem, active=1))
        db.add(Terminal(terminal_id="TERM_01", token_sha256=digest_token(terminal_token), active=1))
        db.add(TerminalIssuer(terminal_id="TERM_01", issuer_id="ORG_01"))
        db.commit()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    service_private_key = ec.generate_private_key(ec.SECP256R1())
    service_raw = service_private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    monkeypatch.setenv("STATUS_SIGNING_PRIVATE_KEY_B64", base64.b64encode(service_raw).decode())
    monkeypatch.setenv("STATUS_SIGNING_KEY_ID", "STATUS_TEST_1")

    with TestClient(app) as test_client:
        test_client.issuer_token = issuer_token
        test_client.terminal_token = terminal_token
        test_client.issuer_private_key = issuer_private_key
        test_client.service_public_key = service_private_key.public_key()
        yield test_client

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def signed_envelope(client, document_id, amount=12500, key_id="ISSUER_KEY_1"):
    issued_at = 1798286400
    canonical = f"AG1|{document_id}|{issued_at}|{amount}|USD".encode("ascii")
    signature = client.issuer_private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    encoded_signature = base64.b64encode(signature).decode("ascii")
    envelope = f"AG1|{document_id}|{issued_at}|{amount}|USD|{key_id}|{encoded_signature}"
    envelope_hash = base64.urlsafe_b64encode(hashlib.sha256(envelope.encode("ascii")).digest()).rstrip(b"=").decode()
    return envelope, envelope_hash


def register(client, document_id):
    envelope, envelope_hash = signed_envelope(client, document_id)
    response = client.post(
        "/v1/documents/register",
        json={"issuerId": "ORG_01", "signedEnvelope": envelope},
        headers={"Authorization": f"Bearer {client.issuer_token}"},
    )
    return response, envelope_hash


def status_body(document_id, envelope_hash):
    return {
        "issuerId": "ORG_01",
        "documentId": document_id,
        "envelopeHash": envelope_hash,
        "nonce": "nonce-value-123456",
    }


def redeem_body(document_id, envelope_hash, idempotency_key):
    return {
        "issuerId": "ORG_01",
        "documentId": document_id,
        "envelopeHash": envelope_hash,
        "terminalId": "TERM_01",
        "idempotencyKey": idempotency_key,
    }


def test_registration_requires_valid_trusted_issuer_signature(client):
    envelope, _ = signed_envelope(client, "INV-100")
    headers = {"Authorization": f"Bearer {client.issuer_token}"}
    valid = client.post("/v1/documents/register",
                        json={"issuerId": "ORG_01", "signedEnvelope": envelope},
                        headers=headers)
    assert valid.status_code == 200
    assert valid.json()["status"] == "ISSUED"

    forged = envelope[:-4] + "AAAA"
    rejected = client.post("/v1/documents/register",
                           json={"issuerId": "ORG_01", "signedEnvelope": forged},
                           headers=headers)
    assert rejected.status_code == 422


def test_unknown_issuer_key_is_rejected(client):
    envelope, _ = signed_envelope(client, "INV-UNKNOWN", key_id="UNTRUSTED_KEY")
    response = client.post(
        "/v1/documents/register",
        json={"issuerId": "ORG_01", "signedEnvelope": envelope},
        headers={"Authorization": f"Bearer {client.issuer_token}"},
    )
    assert response.status_code == 403


def test_signed_status_response_verifies_and_detects_key_id_tampering(client):
    registration, envelope_hash = register(client, "INV-200")
    assert registration.status_code == 200
    response = client.post("/v1/documents/status", json=status_body("INV-200", envelope_hash))
    assert response.status_code == 200
    data = response.json()
    signed_fields = {
        "payload": data["payload"],
        "serviceKeyId": data["serviceKeyId"],
        "signatureAlgorithm": data["signatureAlgorithm"],
    }
    canonical = json.dumps(signed_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    signature = base64.urlsafe_b64decode(data["signature"] + "==")
    client.service_public_key.verify(signature, canonical, ec.ECDSA(hashes.SHA256()))

    signed_fields["serviceKeyId"] = "ATTACKER_KEY"
    tampered = json.dumps(signed_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    with pytest.raises(InvalidSignature):
        client.service_public_key.verify(signature, tampered, ec.ECDSA(hashes.SHA256()))


def test_redemption_is_once_only_and_idempotent(client):
    registration, envelope_hash = register(client, "INV-300")
    assert registration.status_code == 200
    body = redeem_body("INV-300", envelope_hash, "redeem-idempotency-0001")
    headers = {"Authorization": f"Bearer {client.terminal_token}"}
    first = client.post("/v1/documents/redeem", json=body, headers=headers)
    assert first.status_code == 200 and first.json()["replayed"] is False
    retry = client.post("/v1/documents/redeem", json=body, headers=headers)
    assert retry.status_code == 200 and retry.json()["replayed"] is True
    second = client.post("/v1/documents/redeem",
                         json=redeem_body("INV-300", envelope_hash, "redeem-idempotency-0002"),
                         headers=headers)
    assert second.status_code == 409


def test_revocation_is_idempotent_and_updates_status(client):
    registration, envelope_hash = register(client, "INV-400")
    assert registration.status_code == 200
    headers = {"Authorization": f"Bearer {client.issuer_token}"}
    revoke = {
        "documentId": "INV-400",
        "envelopeHash": envelope_hash,
        "reasonCode": "ISSUER_REQUEST",
        "idempotencyKey": "revoke-idempotency-0001",
    }
    first = client.post("/v1/documents/revoke", json=revoke, headers=headers)
    assert first.status_code == 200 and first.json()["replayed"] is False
    retry = client.post("/v1/documents/revoke", json=revoke, headers=headers)
    assert retry.status_code == 200 and retry.json()["replayed"] is True
    status = client.post("/v1/documents/status", json=status_body("INV-400", envelope_hash))
    assert status.json()["payload"]["status"] == "REVOKED"


def test_tampered_hash_and_second_registration_are_rejected(client):
    registration, envelope_hash = register(client, "INV-500")
    assert registration.status_code == 200
    tampered = client.post("/v1/documents/status",
                           json=status_body("INV-500", "x" * 43))
    assert tampered.json()["payload"]["status"] == "CONFLICT"
    duplicate, _ = register(client, "INV-500")
    assert duplicate.status_code == 409


def test_redeemed_document_cannot_be_revoked(client):
    registration, envelope_hash = register(client, "INV-600")
    assert registration.status_code == 200
    terminal_headers = {"Authorization": f"Bearer {client.terminal_token}"}
    redeemed = client.post("/v1/documents/redeem",
                           json=redeem_body("INV-600", envelope_hash, "redeem-idempotency-0006"),
                           headers=terminal_headers)
    assert redeemed.status_code == 200
    revoke = {
        "documentId": "INV-600",
        "envelopeHash": envelope_hash,
        "reasonCode": "ISSUER_REQUEST",
        "idempotencyKey": "revoke-idempotency-0006",
    }
    rejected = client.post("/v1/documents/revoke", json=revoke,
                           headers={"Authorization": f"Bearer {client.issuer_token}"})
    assert rejected.status_code == 409


def test_readiness_and_unknown_document(client):
    assert client.get("/ready").status_code == 200
    unknown = client.post("/v1/documents/status",
                          json=status_body("MISSING", "z" * 43))
    assert unknown.status_code == 200
    assert unknown.json()["payload"]["status"] == "UNKNOWN"


def test_invalid_issuer_credentials_are_rejected(client):
    envelope, _ = signed_envelope(client, "INV-700")
    response = client.post(
        "/v1/documents/register",
        json={"issuerId": "ORG_01", "signedEnvelope": envelope},
        headers={"Authorization": "Bearer invalid-token"},
    )
    assert response.status_code == 403


def test_terminal_cannot_redeem_for_unassigned_issuer(client):
    from app.models import Issuer
    from app.main import get_db
    # The terminal is explicitly scoped to ORG_01 only.
    response = client.post(
        "/v1/documents/redeem",
        json={
            "issuerId": "ORG_02",
            "documentId": "INV-UNAUTHORIZED",
            "envelopeHash": "a" * 64,
            "terminalId": "TERM_01",
            "idempotencyKey": "redeem-unauthorized-0001",
        },
        headers={"Authorization": f"Bearer {client.terminal_token}"},
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "Terminal is not authorized for this issuer"
