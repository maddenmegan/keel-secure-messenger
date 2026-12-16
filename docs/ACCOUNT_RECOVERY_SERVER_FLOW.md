# KEEL Account Recovery — Server-Side Enrollment Milestone

# SUPERSEDED PROTOTYPE NOTICE (2026-12-09)

This server flow is an earlier prototype only. It verifies an account identity P-256 public key currently associated with a per-install Android Keystore private key. If every old device is lost, that private key is not available on the new device; therefore this flow is **not** the final Emergency Recovery design and must not be marketed as complete account recovery. Milestone 08 introduces a separate Account Root Signing Seed and encrypted Recovery Envelope. The API must be migrated to verify root-signed device delegations before release. See `ACCOUNT_KEY_HIERARCHY.md`, `RECOVERY_ENVELOPE_FORMAT_V1.md`, and `MILESTONE_08_CRYPTO_FOUNDATION.md`.


## Goal

Allow a user who has lost every previously trusted device to enroll a newly generated device, provided the user can locally recover the account identity private key from a recovery envelope. The backend never receives a recovery secret, private key, decrypted root key, or plaintext archive content.

## Implemented server protocol

1. New device generates its own P-256 signing keypair. Only the X.509 SubjectPublicKeyInfo public key is sent to the server.
2. Client posts `{identifier, device_id, signing_public_key}` to `POST /v1/recovery/challenges`.
3. The API returns a short-lived, 32-byte random challenge and an opaque challenge ID. Existing and unknown identifiers receive the same status and response shape to reduce account enumeration.
4. For an existing active account, the server stores the challenge bound to account ID, proposed device ID and exact public key.
5. Client locally decrypts the account recovery envelope (not yet implemented in the Android client) and signs the domain-separated `KEEL-RECOVERY-ENROLL-V1` payload using the recovered account identity private key.
6. Client posts `{challenge_id, signature}` to `POST /v1/recovery/complete`.
7. The server verifies the signature with the account identity public key and atomically consumes the one-time challenge, revokes the previous trusted-device set, inserts the bound device and creates a short-lived session.
8. Client can then authenticate normally with the new device's own signing private key. The previous devices are revoked automatically because the recovery flow assumes the old trusted-device set can no longer be confirmed. Any other devices still controlled by the owner can be re-linked from the recovered device.

## Signature payload

UTF-8 bytes, newline-delimited, in this exact order:

```text
KEEL-RECOVERY-ENROLL-V1
<challenge_id>
<device_id>
<base64url-no-padding(signing_public_key_der)>
<base64url-no-padding(challenge_bytes)>
```

The client signs SHA-256(payload) using ECDSA P-256 ASN.1 DER signature encoding, matching the existing device identity signing boundary.

## Security properties

- Challenge is bound to the new device ID and exact device public key; it cannot be reused to authorize another key.
- Challenge expires after five minutes and can be consumed once.
- Device insert, revocation of all previously trusted devices, and session creation are atomic in the PostgreSQL repository implementation.
- Unknown identifiers receive a dummy challenge response that is not persisted, then fail with the same generic recovery error at completion.
- The server stores only public-key material, random challenge bytes, and short-lived recovery metadata.
- PostgreSQL completion locks the challenge and active account row before enrolling a device, so a disabled account cannot complete recovery concurrently.
- Expired/old-used challenges are covered by database retention cleanup.
- Previous device sessions become unusable immediately after recovery because their device records are revoked.

## Not yet implemented — do not claim end-to-end recovery is available

- Recovery secret generation, entropy/format policy, user-safe presentation and offline recovery kit.
- Client-side KDF choice/parameters, local derivation and recovery-envelope encryption/decryption.
- Account-root key lifecycle, version rotation and compromise recovery.
- Android Recovery UI and secure handling of the recovered identity private key.
- Verified phone-number identifier lookup. This server flow currently supports username or opaque account ID only.
- Restore of chat history and Personal Archive contents from encrypted snapshots.
- Real PostgreSQL integration test against a running PostgreSQL server; repository behavior has scripted `database/sql` tests only.
- Independent cryptographic/security audit.

## Regression coverage

- HTTP integration test covers recovery without the old device, a new-device login, rejection of an incorrect identity signature, rejection of challenge replay, and immediate invalidation of the prior device session.
- Store tests cover single-use challenge semantics, atomic rollback in the SQL repository contract, persistence across file-store restarts, backward compatibility with snapshots created before the recovery field existed, and concurrent completion with exactly one winner.
- The SQL repository is still validated with a scripted `database/sql` driver; no live PostgreSQL service has been connected or tested.

## Recovery UX consequence

After successful recovery, all earlier trusted devices are revoked by default. The user must re-link any other devices they still control. The Android UI must explain this before the final recovery action and show the new device as the only active device after completion.

## Important limit

If a user loses all trusted devices and the recovery secret, the backend cannot restore the account identity private key. This is intentional for zero-knowledge recovery and must be explained clearly before users enable recovery.
