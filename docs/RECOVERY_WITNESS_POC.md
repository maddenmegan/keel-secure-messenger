# KEEL Recovery Witness — proof of concept

Status: **reference implementation only; not production anti-rollback protection**.

## Threat being addressed

An Account Root Ed25519 signature authenticates a Recovery Envelope, but it does not prove that the envelope is the newest valid version. A compromised primary API/database or a restored old database snapshot could replay an older, correctly signed envelope. A brand-new device may have no previously cached version checkpoint, so local version memory alone cannot solve this case.

## Intended protocol

1. At account bootstrap, the independent Witness registers the immutable 32-byte Account Root Public Key from an authenticated bootstrap transcript. It must not blindly trust a key supplied by the primary KEEL API.
2. The client creates and root-signs the canonical Recovery Envelope upload payload. The primary KEEL API stores the ciphertext and signature as it does today.
3. The client publishes the exact canonical payload and its Account Root signature directly to the independently operated Witness. The Witness validates the signature and enforces a monotonic per-account key version: first version is 1; each next version must be exactly previous+1. An exact retry of the latest version is idempotent; a fork at the same version, a gap or a rollback is rejected.
4. When restoring on a new device, the client generates a fresh 256-bit nonce using a CSPRNG. It fetches the envelope from the primary KEEL API, then queries the Witness directly (not through the primary API) with that nonce.
5. The Witness returns a short-lived Ed25519-signed checkpoint binding its log ID, account ID, latest key version, SHA-256 digest of the exact canonical envelope signing payload, the Witness-registered Account Root Public Key, client nonce, issue time and expiry.
6. Before installing recovered keys, the client verifies the Witness signature using a witness public key pinned in the app, checks the nonce/expiry/account/version/digest, decrypts the envelope locally with the Recovery Secret, derives the Account Root Public Key from the recovered bundle, compares it with the Root Public Key carried inside the Witness-signed checkpoint, and verifies the Account Root signature over the exact envelope payload.
7. A mismatch or missing/stale Witness checkpoint fails closed. The UI must not say recovery succeeded or show restored history until every verification succeeds.

## Current implementation

`backend/internal/recoverywitness` provides:

- Immutable account-root public-key registration in the reference model.
- Verification of the Account Root signature over the exact canonical envelope upload payload.
- Strict monotonic envelope version acceptance and same-version fork rejection.
- Fresh-nonce, 60-second checkpoint generation signed by the Witness Ed25519 key.
- Client-side checkpoint verification for log/account/version/digest/Witness-registered Root Public Key/nonce/expiry/signature.
- Tests for append/retry, rollback/gap/fork, wrong root signatures, account binding, nonce replay, expiry, digest mismatch, witness signature tampering, immutable root registration, malformed private keys, field-length validation and concurrent identical writes.

`MemoryWitness` is in-memory and intentionally cannot be used for production. It loses state on restart and does not provide durable witness registration, audit history, network endpoints, authenticated initial key registration, key rotation, KMS/HSM protection, monitoring, or independent operations.

## Production requirements (release blockers)

- Run Witness under a genuinely independent administration, cloud account, storage system and failure domain from the primary KEEL API/database. A second process using the same database or credentials is not independent.
- Persist account-root registration and monotonic heads in durable storage with transactionally serialized writes. Backups must not permit silent rollback; use external checkpoint anchoring or a second independent witness.
- Protect the Witness signing key using KMS/HSM, define witnessed key rotation and pin a versioned trusted witness key set in the Android app.
- Verify initial account-root registration from a signed bootstrap transcript, not trust-on-first-use through the primary API.
- Expose an authenticated, privacy-minimal Witness API over TLS, directly addressable by clients. Do not proxy the fresh-nonce checkpoint request through the primary KEEL server.
- Rate-limit and monitor abuse without logging recovery phrases, secrets, private keys, plaintext, filenames or message contents.
- Define failure behavior: if Witness is unavailable, preserve existing local data but do not claim a fresh recovery envelope is backed up or safe for disaster recovery. Retry idempotently.
- Perform restore/replay drills, cross-region failure tests and an independent security review.

## Important limits

This POC is a per-account monotonic witness, not a public Certificate Transparency-style Merkle log. It demonstrates the signing and freshness contract but does not establish decentralised consensus or global consistency between multiple witnesses. A malicious or rolled-back Witness can still lie. Production should use independently operated witnesses or equivalent externally anchored monotonic checkpoints, and clients should compare witness receipts when feasible.

A fresh nonce prevents replay of an old checkpoint only if clients use a cryptographically random nonce once and call the independent Witness directly. Reusing nonces or trusting a checkpoint returned only by the primary KEEL server defeats this property.

The root public key registration process is currently an explicit method in the reference model; it is not connected to account bootstrap. Do not describe anti-rollback as implemented in the product until the complete independent service and Android client verification path are deployed and audited.
