# Android Recovery Envelope upload/rotation signer

Date: 2026-12-09  
Status: **Source adapter and cross-language golden vector implemented. Android Gradle/JUnit execution, exact pinned Bouncy Castle artifact resolution and HTTP-client wiring remain pending.**

## Purpose

The backend `PUT /v2/recovery/envelope` endpoint accepts a new or rotated client-encrypted Recovery Envelope only when the request is signed by the recovery-only Account Root Signing Seed. A regular authenticated device session alone cannot replace the emergency recovery material.

Android source now provides:

- `RecoveryEnvelopeUploadPayload.kdfParametersV1()` — exact compact JSON metadata bytes accepted by the API.
- `RecoveryEnvelopeUploadPayload.buildV1(accountId, envelope)` — canonical LF-separated UTF-8 signing payload.
- `AccountRootEd25519.signRecoveryEnvelopeUploadV1(rootSeed, accountId, envelope)` — Ed25519 signature.
- `AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(rootPublicKey, signature, accountId, envelope)` — local consistency check for tests.

## Canonical payload

The payload has no trailing LF and consists of:

```text
KEEL-RECOVERY-ENVELOPE-UPLOAD-V1
<account-id>
<key-version>
AES-256-GCM
HKDF-SHA-256
<base64url-no-padding exact KDF JSON bytes>
<base64url-no-padding salt>
<base64url-no-padding nonce>
<base64url-no-padding SHA-256 digest of ciphertext>
```

The exact KDF JSON bytes are:

```json
{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}
```

The Go handler verifies the same byte sequence in `recoveryEnvelopeSigningPayload`. The request must serialize `kdf_parameters` as a JSON object with the same compact byte representation; it must not be sent as a quoted JSON string or re-serialized with different whitespace/order after signing.

## Security boundaries

- Root Seed is only used in a short-lived signing operation; the caller remains responsible for clearing its own input copy and any decrypted bundle.
- This signature authorizes envelope metadata/ciphertext storage. It does not prove that the envelope can be decrypted; client-side AES-GCM unwrap and local validation remain authoritative.
- The backend never receives the Emergency Recovery Secret, Root Seed or plaintext account key bundle.
- An authenticated ordinary device cannot rotate the envelope without the root signature.
- Root-key versioning/rotation is not included in this API version.
- A future Android API client must preserve the exact signed KDF JSON bytes and use base64url without padding for binary fields.

## Cross-language golden vector

The Go API package test and the Java/Bouncy Castle self-test both use:

- account: `acct_vector`
- key version: `3`
- salt: bytes `00..1f`
- nonce: bytes `20..2b`
- ciphertext: bytes `00..58`
- RFC 8032 Ed25519 test seed `9d61...7f60`

Both implementations derive the same canonical payload and signature:

`d523c78f0b0f08ad9212535739d83c18d8d17f052b42ed34a5e2de5ead250e1aa720ec952924bf8270877509df7204a8bac5a5134d8283168e6b71dec6c8f00b`

This guards against newline, JSON encoding, base64url, ciphertext-hash and Ed25519 interoperability drift.

## Verification performed

- `./tools/crypto-selftest/run.sh`: 32 envelope checks, 8 canonical payload checks, 20 Ed25519/root-signer checks (60 total).
- `go test -count=1 ./...`: passed.
- `go test -race -count=1 ./...`: passed.
- `go vet ./...`: passed.
- `go build ./cmd/api`: passed.
- API contract YAML parses successfully.

The standalone cryptographic self-test uses the system Bouncy Castle 1.80 jar. The app's exact pinned `bcprov-lts8on:2.73.14` artifact still needs a successful external CI run. Android Gradle/JUnit/device testing and the actual Android HTTP client remain pending. Do not treat this source adapter as an end-user feature or as message E2EE.
