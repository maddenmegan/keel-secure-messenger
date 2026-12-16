# KEEL — Milestone 08K: Independent Recovery Witness Service Plan

**Status:** Versioned implementation contract; first local source slice is implemented in `docs/MILESTONE_08K_IMPLEMENTATION_BN.md`. Not a deployed service and not production anti-rollback protection.
**Predecessor:** 08I in-memory Recovery Witness reference model; 08J local durable FileWitness.
**Related gates:** Milestone 07 live PostgreSQL verification; Android client integration; external security review.

## 1. Objective

Turn the existing Recovery Witness cryptographic core into a separately operated service that can attest to the latest root-authorized Recovery Envelope version. A recovering device must obtain a fresh checkpoint directly from this Witness, independently of the primary KEEL API.

This milestone is not complete merely because an HTTP endpoint exists. Independent operation, authenticated root registration, durable monotonic state, client verification, failure behavior, and restore/replay testing are all required.

## 2. Existing foundation

The current `backend/internal/recoverywitness` package provides:

- immutable Account Root Public Key registration in its reference model;
- verification of the Account Root Ed25519 signature over the exact canonical envelope upload payload;
- strict per-account monotonic envelope versions, rejecting rollback, gaps and same-version forks;
- idempotent retry for an identical latest version;
- short-lived checkpoints bound to a fresh 256-bit client nonce;
- checkpoint signatures binding Witness ID, account, version, payload digest, registered root public key, nonce and time window;
- `FileWitness`, a single-process local append log with hash chaining, per-record Ed25519 signatures, `fsync`, crash-tail recovery and fail-closed corruption detection.

These are useful cryptographic building blocks, not a production service. A local administrator can restore an earlier valid FileWitness log prefix. The implementation is not independently hosted and has no network/API authentication, KMS/HSM, external checkpoint anchor or Android direct client.

## 3. Critical trust decision: initial root registration

**Do not expose `RegisterAccountRoot(accountID, rootPublicKey)` as an unauthenticated HTTP operation.** The method is intentionally lower-level. If a caller can claim an account ID and register an arbitrary first public key, an attacker could permanently occupy that account's Witness registration.

Before writing the registration endpoint, approve a versioned bootstrap-attestation contract that binds all of the following:

- the KEEL account ID assigned during account creation;
- the first device ID and its registered device public key;
- the Account Root Public Key;
- the account-bootstrap event and a unique event/nonce identifier;
- an explicit protocol version and canonical byte encoding.

The Witness must verify both the client's proof of possession and an independently verifiable assertion that the device was legitimately enrolled for that account. The exact issuer key, key distribution, rotation and recovery procedure for that assertion must be documented and pinned/configured independently of the primary database. A signature made only by a newly supplied root key proves possession of that key; by itself it does **not** prove ownership of the claimed KEEL account.

Threat-model boundary: the initial enrollment ceremony is a trust-on-first-binding event. The system must state which enrollment authority is trusted at that moment and what happens if the primary service is already compromised during first registration. Do not imply that a Witness can repair a compromised initial enrollment retrospectively.

## 4. Service boundary and deployment isolation

The production Witness must have:

- a separate deployment, cloud account/project, administrator group and credentials from the primary KEEL API;
- a separate database/backup failure domain; sharing the primary KEEL PostgreSQL cluster or administrator defeats the intended independence;
- TLS with verified server identity and a restricted network policy;
- a signing key held by KMS/HSM or an equivalently reviewed protected key service, never in a source file or ordinary environment variable;
- explicit Witness key ID/version, rotation ceremony and app-pinned trusted-key-set update policy;
- an append-only audit trail that excludes recovery secrets, private keys, plaintext, filenames and message contents;
- rate limits, abuse monitoring, alerting and tested restore/replay procedures;
- externally anchored monotonic checkpoints or a second independent witness so that restoring an old database backup cannot silently roll back the only copy of the Witness head.

The current FileWitness may remain a local development/test backend. It must not be promoted as a production store.

## 5. Proposed HTTP surface (subject to the trust-contract review)

All requests use strict JSON decoding, bounded request bodies, canonical base64url fields, generic errors where account enumeration is possible, and no secret-bearing logs.

| Method / path | Purpose | Required behavior |
|---|---|---|
| `POST /v1/registrations` | Register the initial account-root binding | Accept only a fully verified bootstrap attestation; immutable after success; exact retry idempotent |
| `POST /v1/envelopes` | Append the next signed envelope head | Verify root signature and exact canonical payload; enforce `version = previous + 1`; identical retry idempotent |
| `POST /v1/checkpoints` | Return current signed checkpoint | Require account ID and a fresh 32-byte client nonce plus an Account Root signature over the checkpoint-request payload; bind nonce, latest version, digest, root key and Witness key ID; short expiry |
| `GET /healthz` | Liveness only | No account data or secrets |
| `GET /readyz` | Operational readiness | Report storage/KMS connectivity only; never claim recovery is safe merely because the process is alive |

The Android client must contact the Witness directly for checkpoints. The primary KEEL API must not proxy this request, because a compromised primary server could otherwise replay an old signed checkpoint.

## 6. Persistence contract

Define a small storage interface around the existing reference model rather than coupling HTTP handlers to `FileWitness`:

- `RegisterRoot` — immutable first binding with idempotent exact retry;
- `AppendEnvelope` — atomic root-signature validation and monotonic-head update;
- `LatestCheckpointData` — consistent read of root key and latest version/digest;
- append-only event/audit persistence sufficient for recovery and verification.

The production PostgreSQL implementation must use a dedicated Witness database and a transaction/locking strategy that serializes concurrent updates for one account. A successful append response must not be returned before the durable commit is confirmed. An uncertain commit result must be reconciled by reading the head; it must not be treated as a successful append blindly.

Database restore must be checked against an external monotonic anchor or independent witness before the service resumes issuing fresh checkpoints. If the current head cannot be proven, the service fails closed for checkpoint issuance.

## 7. Android recovery verification contract

The Android client must:

1. generate a fresh 256-bit nonce using the platform CSPRNG for every checkpoint request;
2. obtain the encrypted Recovery Envelope and exact signed payload fields from the primary API;
3. query the independent Witness directly over verified TLS;
4. verify the pinned Witness public key/key ID, account ID, nonce, version, exact payload digest and expiry;
5. decrypt the envelope locally using the Emergency Recovery Secret;
6. derive the Account Root Public Key from the recovered bundle and compare it with the Witness-signed key;
7. verify the Account Root signature over the exact canonical payload bytes;
8. install recovered key material only after every check passes.

Missing, unreachable, stale, mismatched or invalid Witness evidence must fail closed for recovery. Existing local data must remain untouched. The UI must not claim that archive recovery is current or safe when Witness freshness cannot be established.

## 8. Required verification matrix

### Unit / protocol tests

- invalid or absent bootstrap attestation;
- wrong device key, root key, account ID, event ID or protocol version;
- malformed key/signature lengths and non-canonical encodings;
- duplicate identical registration and conflicting root registration;
- valid envelope append, exact retry, fork, rollback and version gap;
- concurrent append attempts where exactly one next-version writer succeeds;
- nonce replay, wrong nonce, expiry, clock skew and checkpoint tampering;
- Witness key ID mismatch and key-rotation overlap policy;
- no sensitive data in logs or error bodies.

### Live integration / operational tests

- clean dedicated PostgreSQL schema migration from zero;
- transaction rollback and crash during append;
- service restart with durable latest head;
- concurrent writers from multiple service instances;
- unavailable database/KMS and uncertain commit handling;
- restore an older database backup and prove the external anchor detects it;
- network partition, region outage and Witness-unavailable recovery behavior;
- direct Android-to-Witness test on at least two physical devices;
- independent security review of bootstrap binding, signing-key lifecycle and rollback guarantees.

## 9. Acceptance criteria

- [ ] Bootstrap root-registration trust contract reviewed and versioned.
- [ ] Registration cannot be claimed by an unauthenticated account-ID assertion.
- [ ] Witness runs in a genuinely independent administration and failure domain.
- [ ] Signing key is KMS/HSM-protected with documented rotation and pinning.
- [ ] Durable storage serializes concurrent monotonic updates and survives restart.
- [ ] External anti-rollback anchor or independent witness detects stale database restores.
- [ ] HTTP API has strict validation, TLS, rate limits and safe error/logging policy.
- [ ] Android queries Witness directly and verifies every checkpoint field.
- [ ] Recovery flow fails closed without fresh valid Witness evidence.
- [ ] Live integration, crash/replay, outage and physical-device tests pass.
- [ ] Independent security review has no unresolved critical/high findings for this scope.

## 10. What this milestone does not deliver

- It does not implement the messaging E2EE protocol or MLS.
- It does not make the primary API trustworthy by itself.
- It does not guarantee anonymity or prevent a compromised endpoint from reading decrypted data.
- It does not provide cloud archive replication or restore; those remain Milestone 09.
- It does not complete the Android messenger experience; those remain Milestone 10.

## 11. Work order

1. Close Milestone 07's real PostgreSQL CI gate and establish the source in the dedicated KEEL repository.
2. Review and approve the initial bootstrap-attestation protocol before adding public registration routes.
3. Implement the Witness storage interface and dedicated PostgreSQL service.
4. Implement HTTP endpoints and service-to-service/client authentication.
5. Add the independent external rollback anchor and operational restore procedure.
6. Implement direct Android Witness client and fail-closed recovery orchestration.
7. Complete live, multi-instance and physical-device verification; obtain independent review.


## 12. Implementation update (10 December 2026)

The first source slice now exists: `recoverywitness.BootstrapAttestation` plus issuer/key-ID-pinned `AttestationPolicy`, attested root registration in MemoryWitness/FileWitness, `internal/witnesshttp` routes, PostgreSQL-backed `SQLWitness`, and the mandatory `MonotonicAnchor` interface. The SQL Witness refuses checkpoint issuance unless the external anchor confirms the exact root binding and current envelope head.

Local Go tests, race tests, vet, default API build, 60 crypto self-tests and the three-workflow full-SHA pin audit pass. The PostgreSQL-tagged integration test is prepared but **has not run** because this environment could not download `github.com/lib/pq` and has no local PostgreSQL/Docker service. There is still no production Enrollment Authority, external anchor adapter, KMS/HSM integration, deployed Witness, Android direct client, or independent security review. Therefore the implementation contract remains open; this source slice is not production anti-rollback protection. See `docs/MILESTONE_08K_IMPLEMENTATION_BN.md`.

## 13. Standards note and 08L follow-on

The present per-account SQL head plus independent monotonic anchor is a bounded rollback-detection design, not a complete key-transparency log. RFC 9162 (Certificate Transparency v2) provides a useful reference for Merkle inclusion and consistency proofs, signed tree heads, auditing and the risk of inconsistent log views. It explicitly notes that a log can show different views to different clients; independent monitors/gossip are relevant to detecting that behavior. See <https://www.rfc-editor.org/rfc/rfc9162.html>.

After 08K is deployed and its client checks are live, propose **08L — Witness Transparency & Consistency**: append-only Merkle event log, signed tree heads, inclusion/consistency proofs, independent monitors or multiple Witness operators, and Android persistence/comparison of previously accepted heads. This is a follow-on engineering gate, not delivered by the current code.

For messaging, RFC 9420 defines MLS as an asynchronous group key-establishment protocol with forward secrecy and post-compromise security; do not infer that it selects KEEL's one-to-one engine. Keep 1:1 protocol selection and MLS group integration as separate Milestone 08 decisions. See <https://www.rfc-editor.org/rfc/rfc9420.html>.
