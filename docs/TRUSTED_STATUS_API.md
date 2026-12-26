# Trusted Status Service — API Contract (Design, Not Deployed)

## Purpose

Define the server contract needed to detect cross-device reuse and document revocation. This document is a design contract only. No production API, database, server keys, or network client is deployed by this repository yet.

## Trust boundaries

- Issuer private signing keys remain with issuers and are never uploaded to the verifier app or placed in a QR code.
- The service has its own separate response-signing key. The Android app pins the service public key through a trusted release process.
- A QR signature proves that the signed fields were issued by a trusted issuer and were not changed. It does not prove that the document has not been copied, redeemed, or revoked.
- The service must authenticate issuer write operations. A public verifier may query status but must not be able to mark arbitrary documents as redeemed.
- All requests use TLS. The app must not silently treat network failure as a clean status.

## Stable identifiers

- `issuerId`: stable identifier for the legal/business issuer; it does not change when that issuer rotates a signing key.
- `keyId`: identifier for one issuer signing key; each key maps to exactly one `issuerId`.
- `documentId`: unique within an issuer.
- The server's uniqueness key is `(issuerId, documentId)`, never `keyId` alone.

## API version

All endpoints are under `/v1`. JSON is UTF-8. Unknown fields may be ignored by clients; required fields and enum values are strict.

## 1. Check document status

`POST /v1/documents/status`

Request:

```json
{
  "issuerId": "ORG_01",
  "documentId": "INV-2026-000042",
  "keyId": "KEY_2026_A",
  "envelopeHash": "base64url-sha256-of-exact-envelope",
  "nonce": "random-client-challenge",
  "clientTime": "2026-12-26T12:00:00Z"
}
```

Response body (signed by the service response key):

```json
{
  "status": "ISSUED",
  "issuerId": "ORG_01",
  "documentId": "INV-2026-000042",
  "envelopeHash": "base64url-sha256-of-exact-envelope",
  "checkedAt": "2026-12-26T12:00:01Z",
  "nonce": "random-client-challenge",
  "serviceKeyId": "STATUS_2026_A",
  "signature": "base64url-signature-over-canonical-response"
}
```

Allowed statuses:
- `ISSUED`: signature and issuer binding are valid; no redemption/revocation event is known.
- `REDEEMED`: a prior authorized redemption exists.
- `REVOKED`: issuer or authorized administrator revoked the document.
- `UNKNOWN`: the server has no authoritative record.
- `CONFLICT`: identifier exists but the presented envelope hash differs from the registered document.
- `REVIEW_REQUIRED`: conflicting or suspicious events require manual review.

A response is accepted only if its service signature, nonce, requested identifiers, and envelope hash all match. The app must show the check time and distinguish online-confirmed status from cached/offline status.

## 2. Redeem / mark as used

`POST /v1/documents/redeem`

This endpoint is for an authenticated, authorized redemption terminal only. It requires an idempotency key and an authenticated terminal identity.

Request:

```json
{
  "issuerId": "ORG_01",
  "documentId": "INV-2026-000042",
  "envelopeHash": "base64url-sha256-of-exact-envelope",
  "terminalId": "WAREHOUSE_02",
  "idempotencyKey": "random-unique-operation-id",
  "observedAt": "2026-12-26T12:05:00Z"
}
```

The server must enforce a database uniqueness/transaction rule so only one first redemption succeeds for a document. Retries with the same idempotency key return the original result. A second redemption using a different idempotency key returns `ALREADY_REDEEMED` and the first redemption timestamp/terminal reference according to the caller's access rights.

## 3. Revoke document

`POST /v1/documents/revoke`

Requires issuer authentication, authorization for the issuerId, a reason code, and an idempotency key. Revocation is append-only and cannot be silently erased. Reversal, if permitted, is a separately signed audited event.

## 4. Key registry

`GET /v1/issuers/{issuerId}/keys`

Returns issuer public keys, key identifiers, validity windows, status (`ACTIVE`, `RETIRED`, `REVOKED`), and stable issuer binding. Key retirement does not rewrite historical document identity. A revoked key must not validate newly presented documents unless a separately defined historical validation policy applies.

Key registry updates must be authenticated and auditable. The app must never trust key material supplied only by an unsigned QR payload.

## Offline policy

- Offline verification may report only: `SIGNATURE_VALID — STATUS_NOT_CHECKED`.
- A cached status must show its original check timestamp and a configured maximum age.
- Expired cache, no cache, network timeout, TLS failure, or invalid service signature must never be displayed as `ISSUED`.
- A deployment that must prevent double redemption across disconnected warehouses needs either an online atomic redemption check or preallocated, cryptographically signed one-time redemption rights with strict per-terminal limits and later reconciliation. A local phone history alone cannot guarantee global one-time use.

## Minimum server-side security requirements

1. Transactional uniqueness on `(issuerId, documentId)` for redemption.
2. Strong issuer and terminal authentication, least-privilege authorization, and key rotation.
3. Append-only audit events with server timestamps.
4. Rate limits, request size limits, replay protection, and idempotency.
5. Signed status responses bound to nonce, identifiers, envelope hash, and check time.
6. Backups, restore drills, monitoring, incident response, and key-compromise procedures.
7. Privacy minimization: do not return personal/customer data in public status queries.

## Required integration tests before release

- Two different terminals redeem the same document concurrently: exactly one succeeds.
- Same idempotency key retried: same result, no duplicate event.
- Different envelope hash for an existing identifier: `CONFLICT`.
- Revoked document: never returns `ISSUED`.
- Expired/revoked issuer key: rejected according to documented historical policy.
- Tampered response, wrong nonce, wrong hash, stale cache, timeout, and offline mode: never shown as online-confirmed.
- Key rotation preserves the same stable issuerId and duplicate history.
