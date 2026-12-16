# Root-authorized emergency device recovery — API v2

**Status:** Backend root-recovery and Recovery Envelope store/HTTP lifecycle implementations are present. Android source includes the Ed25519 root signer and exact Recovery Envelope upload/rotation payload builder, but the Android API client/UI and local full recovery orchestration are not wired. PostgreSQL live verification and production security review remain pending.

## Security model

The first account bootstrap may optionally enroll a raw 32-byte Ed25519 Account Root Signing Public Key. The corresponding 32-byte seed is generated and held by the client, then included only inside the client-encrypted Emergency Recovery Envelope. It is never sent to the backend.

The first device binds the root public key to bootstrap using its existing P-256 device identity key. When `account_root_signing_public_key` is supplied, `device_binding_signature` must sign the V2 bootstrap payload. A V1 bootstrap signature cannot authorize an added root key.

Root-enrolled accounts use the V2 recovery endpoints. The old per-install P-256 V1 recovery path is denied for root-enrolled accounts to prevent a downgrade. Legacy accounts without a root public key can still use the old development-only V1 flow until explicitly migrated; they are not covered by the new root-authorized guarantee.

## Bootstrap extension

`POST /v1/accounts/bootstrap` accepts the optional field:

```json
{
  "account_root_signing_public_key": "<base64url-no-padding of 32 raw Ed25519 public-key bytes>"
}
```

When present, the first device signs this UTF-8 payload, with LF separators and no trailing LF:

```text
KEEL-DEVICE-BOOTSTRAP-V2
<canonical-lowercase-username>
<device-id>
<base64url-no-padding device P-256 signing public-key DER>
<base64url-no-padding raw Ed25519 account-root public key>
```

The bootstrap registration token remains required. The root key is optional only to preserve compatibility with existing development/legacy accounts. New production account creation must require it.

## Start recovery

`POST /v2/recovery/challenges`

Request:

```json
{
  "identifier": "username-or-account-id",
  "device_id": "new-device-id",
  "signing_public_key": "<base64url-no-padding P-256 SubjectPublicKeyInfo DER>"
}
```

The server returns an accepted-shaped response for known, unknown, and legacy accounts. Only an account with a registered root key gets a persisted, single-use challenge. Challenges are random 32-byte values and expire after five minutes. The proposed device ID and P-256 public key are stored with the challenge.

## Complete recovery

After the client locally decrypts the Recovery Envelope and recovers the 32-byte Ed25519 seed, it derives the Ed25519 keypair locally and signs this exact UTF-8 payload (LF separators, no trailing LF):

```text
KEEL-ROOT-RECOVERY-ENROLL-V2
<account-id>
<challenge-id>
<new-device-id>
<base64url-no-padding new-device P-256 signing public-key DER>
<base64url-no-padding challenge bytes>
```

Request:

```json
{
  "challenge_id": "<challenge-id>",
  "root_signature": "<base64url-no-padding 64-byte Ed25519 signature>"
}
```

The server verifies the signature against the account's stored 32-byte root public key. It then atomically consumes the challenge, revokes the prior trusted devices, enrolls the new device public key and creates a session. The recovery secret, root seed, decrypted bundle, Archive Root Key and chat history never pass through this API.

## Invariants

- Ed25519 public key is exactly 32 bytes; signature exactly 64 bytes.
- Device key remains a P-256 Android Keystore key; the root key is a separate Ed25519 recovery authority.
- Domain separation uses `KEEL-ROOT-RECOVERY-ENROLL-V2`.
- Signed data binds account, challenge, new device ID, device public key and challenge bytes.
- Challenge is short-lived and single-use; storage consumes it and revokes/enrolls devices in one atomic transaction.
- Unknown and legacy accounts receive the same start-response shape. Completion returns a generic recovery failure.
- Root-enrolled accounts cannot downgrade to V1 recovery.
- Server stores only public keys, challenges and device records; never secret recovery material.

## Recovery Envelope store/API lifecycle

See `RECOVERY_ENVELOPE_API_V2.md` for the full upload, root-signature, rotation and challenge-bound restore contract. The API stores only the encrypted envelope and public KDF metadata. The authenticated upload endpoint requires an Ed25519 signature from the recovery-only Account Root Signing Seed; the Android source now exposes `AccountRootEd25519.signRecoveryEnvelopeUploadV1` and `RecoveryEnvelopeUploadPayload.buildV1` for the exact canonical bytes. A shared fixed vector is verified in both Go and Java/Bouncy Castle tests.

## Outstanding work

- Connect the Android API client to envelope upload/restore and recovery completion; the source signer is not yet wired to network calls.
- Add Android recovery UI and the high-entropy, human-friendly Recovery Kit presentation/export with checksum and typo detection.
- Add root-key versioning and a reviewed root-key rotation/revocation ceremony before production.
- Complete local recovery-envelope decryption and end-user recovery orchestration on Android.
- Run the tagged integration suite against a real PostgreSQL 18 instance; the CI job exists but no successful live run has been observed in this execution environment.
- Verify server-side API semantics under real DB concurrency and obtain independent security review.
