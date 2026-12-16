# Backend milestone 1 — Identity proof and opaque mailbox

Status: implemented as a development-only vertical slice; not production-ready. Trusted-device enrollment/listing/revocation and bounded rate-limit checks were added in the current milestone.

## Implemented

- Admin-gated first-account bootstrap (`KEEL_REGISTRATION_TOKEN`).
- Username reservation with conservative syntax rules.
- Initial device binding: account identity P-256 ECDSA key signs a domain-separated binding of the username, initial device ID and device signing public key. The Android implementation uses the matching `KEEL-DEVICE-BOOTSTRAP-V1` format.
- Trusted-device linking: an already authenticated device proves possession of the account identity key to authorize a new device signing public key; the new device receives its own signing key and the identity private key is not uploaded.
- Authenticated device listing and per-account device revocation. Revocation invalidates the target device sessions.
- One-time 256-bit authentication challenge, two-minute expiry and P-256 ECDSA proof-of-possession.
- Replay protection through atomic one-time challenge consumption in the current store implementation.
- Random 256-bit opaque bearer tokens; only SHA-256 token digests are retained by the store interface.
- Fifteen-minute sessions.
- Authenticated `/v1/me` endpoint.
- Sender signature verification over a domain-separated envelope containing route fields and a SHA-256 digest of the opaque payload.
- Device-scoped mailbox read, acknowledgement and seven-day message TTL.
- Device revocation invalidates sessions associated with that device.
- Request body limits, strict JSON decoding, safe ID character sets, per-IP development rate limits with a bounded in-memory limiter, and basic security headers. Device listing, inbox listing, acknowledgement and operator bootstrap have separate rate-limit buckets. Failed bootstrap-token attempts are counted before token verification to limit online guessing.

## Explicitly not implemented

- Production persistent storage: the server can use a development-only `store.File` when `KEEL_DATA_DIR` is set; otherwise it uses `store.Memory`. The file store survives a single process restart but is a bounded, unencrypted-at-rest JSON snapshot, supports only one server process, and is not PostgreSQL or production storage. See `docs/BACKEND_FILESTORE_MILESTONE.md`.
- Phone number verification/login: the user selected phone + username, but no SMS provider or verified-number storage has been connected. Current auth supports username / opaque account ID only.
- Passkeys / Credential Manager.
- Signal Protocol / Double Ratchet / PQXDH integration. The API accepts opaque bytes and cannot prove they are ciphertext.
- QR/out-of-band pairing UX, account identity-key rotation/recovery, prekey publication/fetch, contact discovery, key transparency, push, WebSocket, attachments or calls.
- Distributed rate limiting, abuse systems, production TLS termination, secret manager integration, observability and independent audit.

## Wire-signing formats

All strings below use UTF-8, LF (`\n`) separators, no trailing LF. Public keys and binary values are Base64url without padding unless otherwise noted.

Device binding:

```text
KEEL-DEVICE-BOOTSTRAP-V1\n{lowercase_username}\n{device_id}\n{base64url(signing_public_key)}
```

Trusted-device linking (signed by the existing account identity private key):

```text
KEEL-DEVICE-LINK-V1\n{account_id}\n{new_device_id}\n{base64url(new_device_signing_public_key)}
```

This backend route is implemented, but no QR pairing or user-facing approval screen exists yet. A linked device gets its own authentication signing key; it does not receive the account identity private key. Current recovery and identity-key rotation are not implemented, so losing the original identity-key holder can strand device enrollment and needs a designed recovery ceremony before production.

Challenge authentication:

```text
KEEL-AUTH-V1\n{account_id}\n{device_id}\n{challenge_id}\n{base64url(challenge_bytes)}
```

Message envelope signature:

```text
KEEL-MESSAGE-V1\n{message_id}\n{sender_account_id}\n{sender_device_id}\n{recipient_account_id}\n{recipient_device_id}\n{hex(sha256(ciphertext_bytes))}
```

The device signatures are ECDSA P-256 over SHA-256. Public keys are X.509 SubjectPublicKeyInfo DER, matching Android Keystore `PublicKey.encoded`; signatures are ASN.1 DER. These signatures authenticate key possession and envelope routing; they do not encrypt message contents. A separately reviewed client-side E2EE protocol is mandatory before real user messaging.

## Production persistence target

`migrations/001_initial_postgres.sql` documents the first PostgreSQL schema. It is not wired into the runtime yet. A development-only file snapshot store is now available, but does not satisfy production persistence requirements. Before production, implement a PostgreSQL repository with transactions for challenge consumption/session issuance and message insertion; require TLS server verification; use a least-privilege DB role; and run migration, integration and restore tests.

## Development server exposure guard

The executable binds to `127.0.0.1:8080` by default and refuses non-loopback listeners unless `KEEL_DEV_ALLOW_REMOTE=1` is explicitly enabled for an isolated development network. A configured operator registration token must be at least 32 bytes. This is a safety guard for the current development service, not production hosting guidance.
