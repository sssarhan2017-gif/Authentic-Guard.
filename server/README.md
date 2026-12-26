# Authentic Guard Status Service (Alpha)

This is a runnable backend implementation for a **single authoritative service deployment**. It is not yet integrated into the Android app and is not a production deployment.

## Capabilities

- Register a document only after verifying its ECDSA/SHA-256 signature against an active issuer public key trusted by the server.
- Check current status with a nonce-bound ECDSA P-256 / SHA-256-signed response.
- Atomically redeem a document once, with idempotent retries.
- Revoke an issued document with an auditable event.
- Enforce stable issuer identity and terminal-specific credentials.
- Use PostgreSQL in deployment; SQLite is for local development/tests.

## Run locally

```bash
cd server
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL=sqlite:///./authentic_guard.db
export STATUS_SIGNING_PRIVATE_KEY_B64="$(python -c 'import base64; from cryptography.hazmat.primitives.asymmetric import ec; from cryptography.hazmat.primitives import serialization; k=ec.generate_private_key(ec.SECP256R1()); d=k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()); print(base64.b64encode(d).decode())')"
export STATUS_SIGNING_KEY_ID=STATUS_DEV_1
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The command above generates a valid temporary ECDSA P-256 PKCS#8 DER private key for local development; the previous raw-random-byte example was not a valid encoded EC private key. For a client pin, export the matching public key as X.509 SubjectPublicKeyInfo DER from the same key. Keep production private keys in server secret storage; never put them in the Android APK or Git repository. Never use a temporary development key for a production deployment.

## Container deployment (private host)

1. Install Docker Engine and the Compose plugin on a maintained Linux host.
2. Copy `.env.example` to `.env` on that host only. Do not commit the real file.
3. Generate a strong URL-safe database password and an ECDSA P-256 private key encoded as DER then Base64. Store both in a protected secret manager where possible. Set a stable `STATUS_SIGNING_KEY_ID`.
4. Start the service with `docker compose up -d --build`.
5. Confirm `curl http://127.0.0.1:8000/health` works from the host.
6. Put a maintained TLS reverse proxy in front of the loopback-only API port before allowing remote access. Restrict status endpoint abuse with rate limits and request-size limits.
7. Back up PostgreSQL and test restoration before registering real documents.

The Compose file binds the API only to `127.0.0.1`; it is intentionally not exposed directly to the public internet. Use a URL-safe password (letters, numbers, hyphen, underscore) to avoid URL-encoding errors in the PostgreSQL connection string.

## Registering a trusted issuer signing key

The issuer signing public key must be independently authenticated before provisioning. Export it in PEM SubjectPublicKeyInfo format and provide it to the one-time operator tool along with the issuer identity and key ID. The tool stores the public key and prints a one-time API bearer token; it never stores the issuer private key. The issuer private key remains in the issuer's secure signing environment.

Registration accepts the signed QR envelope itself. The service parses the exact AG1 fields, verifies the signature over the canonical first five fields using ECDSA/SHA-256, and only then registers the SHA-256 URL-safe hash of the complete envelope. The public status/redeem APIs use that complete-envelope hash.

## Bootstrap credentials

Use `python scripts/provision_credential.py` from the server directory to provision an issuer or terminal through a controlled operator process before use. Store only SHA-256 hashes of high-entropy random bearer tokens in the database. Give each issuer and terminal a different token. Do not expose registration or provisioning endpoints publicly.

## Endpoints

- `GET /health`
- `POST /v1/documents/register` — issuer bearer token and `{issuerId, signedEnvelope}`
- `POST /v1/documents/status` — signed public status response
- `POST /v1/documents/redeem` — terminal bearer token
- `POST /v1/documents/revoke` — issuer bearer token

## Important limitations before production

- Android has a bounded HTTPS client and ECDSA response-verification code, but the current MainActivity does not yet call the service. A real endpoint and pinned service public key are not configured.
- This alpha requires TLS termination at a trusted reverse proxy.
- Production must use PostgreSQL, managed secret storage, backups, monitoring, rate limiting, and audit-log retention controls.
- Configure a stable ECDSA P-256 signing key and publish its X.509 SubjectPublicKeyInfo public key through a trusted app release.
- Add integration tests against PostgreSQL and a two-terminal concurrency test before production use.
- SQLite local mode is not suitable for multiple service instances.
