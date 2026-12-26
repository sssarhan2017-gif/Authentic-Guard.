# Authentic Guard — Threat Model (Pre-Production)

## Assets to protect

- Integrity and origin of signed document fields.
- Issuer private signing keys.
- Trust registry and issuer-to-key bindings.
- Redemption and revocation state.
- Audit events and terminal identities.
- User/device data and service credentials.

## Security goals

1. Detect modification of signed fields.
2. Reject unknown, malformed, or untrusted issuer keys.
3. Preserve stable issuer identity across key rotation.
4. Detect repeated checks on one device without claiming global detection.
5. Once the central service is deployed, enforce one-time redemption atomically across connected terminals.
6. Clearly distinguish signature validity from current redemption/revocation status.

## Threats and controls

| Threat | Current control | Remaining requirement |
|---|---|---|
| QR field tampering | Canonical payload + ECDSA/SHA-256 verification | Provision real issuer public keys securely |
| Forged/unknown issuer | Empty-by-default trusted-key allow-list | Authenticated issuer onboarding and key registry updates |
| QR copied and scanned again on same device | Persistent local history | UI should describe this as local repeat only |
| QR copied to another device | No global control in current app | Central status service and atomic redemption |
| Key rotation hides local repeat | Stable issuerId association in registry/history | Provision old/new key mapping through authenticated registry |
| Revoked document accepted offline | No authoritative offline revocation guarantee | Signed, expiring revocation snapshots and explicit stale/offline state |
| Fake service response | Not applicable until service integration | Pin service public key; verify signed response, nonce, IDs and envelope hash |
| Replay of redemption request | Not implemented in app/server | Authenticated terminals, idempotency keys, transactional uniqueness |
| Compromised issuer key | No live revocation feed | Key revocation, incident procedure, historical validation policy |
| Modified APK / malicious distribution | CI APK signature checks | Stable owner-controlled release key, reproducible release process, Play distribution review |

## Trust boundaries

- The QR code is untrusted input, including its key identifier.
- A key identifier alone does not establish an issuer identity.
- A valid document signature is not proof that the document is unused or unrevoked.
- The local device history is not a shared source of truth and can be cleared by device reset or app-data removal.
- The future status service is a separate trust domain. Its signing key must not be the same as any issuer document-signing key.

## Release gates

Do not label a build production-ready until all are satisfied:

- [ ] Stable release keystore is owner-controlled, backed up and used consistently.
- [ ] Release APK is non-debuggable, minified/inspected as appropriate, and signed with the stable key.
- [ ] Trusted issuer keys and issuer identities are provisioned from an authenticated source.
- [ ] Service status responses are signed and verified by the app.
- [ ] Redemption is atomic and tested with concurrent requests from separate terminals.
- [ ] Offline status is explicitly marked as unchecked or stale; never silently treated as current.
- [ ] Security tests cover malformed QR, signature tampering, key rotation, revocation, replay and response tampering.
- [ ] Physical-device installation, upgrade and rollback tests pass.
- [ ] Independent security review is complete.

## Current honest status

The repository currently contains an Android prototype, local duplicate history, cryptographic verification code, CI emulator checks, and design documents for the future central status service. It does not yet contain a deployed central service, production issuer trust data, or a stable owner-controlled release signing key. Therefore it is not production-ready.
