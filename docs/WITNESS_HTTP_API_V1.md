# KEEL Recovery Witness HTTP API — v1

**Status:** Local implementation contract. Not a deployed production endpoint.

Base behavior:

- All routes require verified HTTPS by default. Cleartext HTTP is permitted only when an explicit development option is enabled and the peer IP is loopback.
- JSON bodies are limited to 32 KiB, unknown fields are rejected, and binary values use canonical unpadded base64url.
- Responses are `no-store`; errors use stable generic codes and do not include account secrets or cryptographic details.
- Clients must contact the independently deployed Witness directly, never through the primary KEEL API.

## 1. Register an initial account root

`POST /v1/registrations`

```json
{
  "attestation": {
    "protocol_version": 1,
    "issuer_id": "enroll_authority_v1",
    "issuer_key_id": "enroll_key_2026_01",
    "witness_id": "witness_primary_1",
    "account_id": "account_opaque_id",
    "username": "sample_user",
    "device_id": "first_device_id",
    "bootstrap_event_id": "unique_bootstrap_event",
    "device_identity_public_key": "<canonical-base64url-DER>",
    "device_signing_public_key": "<canonical-base64url-DER>",
    "account_root_signing_public_key": "<canonical-base64url-32-bytes>",
    "device_binding_signature": "<canonical-base64url-signature>",
    "bootstrap_transcript_sha256": "<canonical-base64url-32-bytes>",
    "issued_at_unix": 1796860000,
    "expires_at_unix": 1796860300,
    "issuer_signature": "<canonical-base64url-64-bytes>"
  }
}
```

The real `issued_at_unix` and `expires_at_unix` values must be current Unix seconds; the example numbers are illustrative only. The exact issuer-signed canonical payload is defined by `BootstrapAttestation.CanonicalPayload` in source.

Success: `201 Created` with `status`, `account_id` and `bootstrap_event_id`. Exact retries are idempotent. Changed root, event or attestation bindings return `409 root_registration_conflict`.

The Enrollment Authority's Ed25519 public key and expected issuer/Witness IDs are pinned in Witness configuration. The issuer must independently validate account allocation and the first device's V2 bootstrap proof before attesting. This API does not itself provision or govern that authority.

## 2. Append a root-authorized Recovery Envelope version

`POST /v1/envelopes`

```json
{
  "account_id": "account_opaque_id",
  "key_version": 1,
  "canonical_payload": "<canonical-base64url-exact-signed-payload-bytes>",
  "root_signature": "<canonical-base64url-64-byte-Ed25519-signature>"
}
```

The canonical payload is the exact `KEEL-RECOVERY-ENVELOPE-UPLOAD-V1` payload already used by the primary Recovery Envelope API. The Witness verifies the registered Account Root Ed25519 signature and strict monotonic version progression. Only `previous + 1` is accepted; exact same-version/digest retries are idempotent; same-version forks, gaps and rollback are rejected.

Success: `202 Accepted`. A database commit whose external anchor update has not been confirmed is not reported as success; an exact retry reconciles that state. The HTTP request can receive a temporary unavailable response after SQL commit if the independent anchor is unavailable.

## 3. Request a fresh checkpoint

`POST /v1/checkpoints`

```json
{
  "account_id": "account_opaque_id",
  "nonce": "<canonical-base64url-32-random-bytes>",
  "root_signature": "<canonical-base64url-64-byte-Ed25519-signature>"
}
```

The client generates a new 256-bit nonce using a CSPRNG. It signs this domain-separated request payload with the recovered Account Root Signing Seed:

```text
KEEL-RECOVERY-WITNESS-CHECKPOINT-REQUEST-V1
<account_id>
<base64url-no-padding nonce>
```

This proof-of-possession requirement is important: a fresh nonce prevents replay, but a nonce by itself does not authenticate the caller. The Witness verifies the Root signature before returning checkpoint state. Unknown accounts, missing heads and invalid root proofs share the same generic `404 witness_record_unavailable` response.

Success: `200 OK` with:

```json
{
  "log_id": "witness_primary_1",
  "witness_key_id": "<base64url-no-padding first 16 bytes of SHA-256(public key)>",
  "account_id": "account_opaque_id",
  "key_version": 1,
  "payload_sha256": "<base64url-no-padding-32-bytes>",
  "root_public_key": "<base64url-no-padding-32-bytes>",
  "nonce": "<same base64url nonce>",
  "issued_at": "2026-12-10T00:00:00Z",
  "expires_at": "2026-12-10T00:01:00Z",
  "signature": "<base64url-no-padding-64-byte-Witness-signature>"
}
```

The signed checkpoint payload uses domain `KEEL-RECOVERY-WITNESS-CHECKPOINT-V2` and includes `log_id`, `witness_key_id`, account ID, envelope version, payload digest, registered root key, nonce and issuance/expiry timestamps.

`witness_key_id` is a 128-bit SHA-256 fingerprint identifier. It does not authenticate an arbitrary response key by itself. The Android client must compare the ID and key against a versioned app-pinned Witness trust set. Key rotation requires an independently reviewed trust-set update, overlap period, retirement policy and emergency revocation procedure.

Before installing recovered key material, Android must also verify the exact envelope payload digest, root public key, nonce, time window and Witness signature, decrypt the envelope locally, derive the root public key from the recovered bundle, and verify the Account Root signature over the exact canonical envelope payload.

## 4. Health and readiness

- `GET /healthz`: process liveness only; `200` does not imply that a recovery checkpoint can be issued.
- `GET /readyz`: `200` only if state, attestation verifier and configured readiness checks succeed. A production SQL Witness readiness check must verify both the dedicated database and independent monotonic anchor.

## 5. HTTP status summary

| Status | Meaning |
|---|---|
| 200 | Fresh checkpoint returned |
| 201 | Initial root binding registered or exact retry accepted |
| 202 | Envelope append accepted and anchor confirmed |
| 400 | Invalid JSON, field or encoding |
| 401 | Bootstrap attestation invalid |
| 404 | Generic unavailable record / invalid checkpoint proof |
| 409 | Conflicting root binding or envelope version |
| 413 | Request body too large |
| 415 | JSON content type required |
| 426 | HTTPS required |
| 429 | Local rate limit exceeded |
| 503 | Database, signer, anchor or readiness dependency unavailable/mismatched |

The current per-process rate limiter is not sufficient for a multi-instance production deployment. Add distributed limits and abuse monitoring at the independently operated edge.
