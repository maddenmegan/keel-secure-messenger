# KEEL — Milestone 08K: Witness Service Engineering Slice

**Status:** Local source implementation slice and tests prepared. **Milestone 08K is not complete and no production Witness is deployed.**
**Canonical source line:** 07D reconciled source + this 08K implementation.
**Date:** 10 December 2026

## Executive result

The first implementation slice moves the previous 08I/08J in-process Witness reference model toward an independently operated Recovery Witness service. It adds an attested bootstrap-registration contract, a strict HTTP handler, a PostgreSQL-backed state implementation, and a required external monotonic-anchor interface.

The service is intentionally fail-closed: a SQL Witness does not issue a fresh checkpoint unless the independent anchor confirms that the database head, account root key, bootstrap event and envelope digest all match. The external anchor is a required dependency, not an optional fallback.

## 1. Initial account-root registration trust contract

A Witness must not accept a public registration containing only `account_id` and an arbitrary root public key.

`recoverywitness.BootstrapAttestation` binds:

- protocol version, Enrollment Authority ID, issuer key ID and target Witness ID;
- the allocated KEEL account ID and username;
- first device ID and a unique bootstrap event ID;
- device identity public key (used to verify the device proof);
- separate device signing public key (included in the V2 bootstrap transcript);
- Account Root Ed25519 public key;
- device-binding signature and transcript SHA-256;
- issue/expiry times and Enrollment Authority Ed25519 signature.

The Witness verifies the issuer ID and issuer key ID pin, Witness pin, issuer signature, validity window, exact canonical encoding, P-256 device proof and bootstrap transcript digest. The code deliberately models the two P-256 public keys separately because the existing KEEL bootstrap V2 contract has separate `identity_public_key` and `signing_public_key` values.

**Trust limitation:** the Enrollment Authority is the authority for the account-ID-to-first-device allocation. If that issuer signs a false mapping, the Witness accepts the issuer's statement. The issuer's key, account-allocation process, administration, audit and recovery must therefore be independent and tightly controlled. This code does not create or deploy that issuer.

Root registration in MemoryWitness and FileWitness now records the bootstrap event ID and attestation digest. Exact retries are idempotent; changed bindings and event-ID reuse across accounts conflict. FileWitness persists this binding in its signed local log.

## 2. HTTP service boundary

New package: `backend/internal/witnesshttp`. The checkpoint response includes `witness_key_id`, a 128-bit SHA-256 public-key fingerprint covered by the V2 Witness signature; clients still require an app-pinned versioned trust set.

Routes:

- `GET /healthz` — liveness only;
- `GET /readyz` — fails closed unless state, verifier and readiness check are configured;
- `POST /v1/registrations` — requires a verified bootstrap attestation; raw root-key registration is not exposed;
- `POST /v1/envelopes` — accepts the next Account Root-signed canonical envelope payload;
- `POST /v1/checkpoints` — accepts account ID, a fresh 32-byte client nonce and an Account Root signature over the request; returns a short-lived signed checkpoint.

HTTP safeguards include strict JSON decoding, rejection of unknown fields, JSON content-type validation, bounded request bodies, canonical unpadded base64url, `Cache-Control: no-store`, safe error codes, TLS-required-by-default behavior, explicit loopback-only insecure development mode, and a bounded per-process IP rate limiter.

The per-process limiter is only a local safety net. Production requires distributed edge/API rate limits and abuse monitoring. Clients must query the Witness directly; the primary KEEL API must not proxy checkpoint requests.

## 3. PostgreSQL-backed Witness state

New implementation: `backend/internal/recoverywitness/sql.go`.

`SQLWitness` uses a dedicated PostgreSQL database and `database/sql`. It supports a `crypto.Signer` with an Ed25519 public key, allowing a future KMS/HSM adapter without exporting the private signing key into the application. No KMS/HSM adapter is included yet.

The schema tracks:

- immutable account root public key and bootstrap attestation binding;
- current monotonic Recovery Envelope version and exact canonical payload digest;
- root-registration and envelope-append event records;
- a versioned, checksummed Witness schema migration ledger.

Per-account PostgreSQL advisory locks and row locks serialize concurrent updates. Envelope signatures and version transitions are validated before database changes. After the durable SQL commit, the independent anchor is advanced. If anchor advancement fails, the API does not report success; retrying the exact same envelope can reconcile the anchor. No checkpoint may be issued until the database and independent anchor match.

The migration refuses to adopt untracked pre-existing Witness tables and rejects unknown or modified migration history. The Witness database must be a separate database/service in a genuinely different administrative, credential and backup failure domain from the primary KEEL database.

## 4. Independent monotonic anchor contract

New interface: `MonotonicAnchor` in `anchor.go`.

The external anchor must independently and durably support:

- immutable root registration;
- exact idempotent retry;
- atomic version advancement by exactly one;
- strict comparison of account, root key, bootstrap event, attestation digest, version and payload digest;
- readiness and explicit unavailable/mismatch errors.

`SQLWitness` requires the per-account anchor at construction. It checks that anchor before advancing a new envelope and before issuing a checkpoint. Restoring the SQL account state to an older head must cause checkpoint issuance to fail closed.

### Global Merkle tree-head anchor (08L follow-through)

A separate `TransparencyTreeAnchor` is also required by `NewSQLWitness`. It stores the global `(log_id, key_id, tree_size, root_hash, timestamp)` outside the Witness database. When the local database is ahead, SQLWitness submits a consistency proof to advance the external anchor. When the local database is behind the external head or the root differs at the same size, the service fails closed. Append retries reconcile uncertain post-commit anchor outcomes. The interface is now used by 08L's readiness, proof and checkpoint paths; it is not yet backed by a production remote service.

A test/development `MemoryTransparencyTreeAnchor` exercises signed-head verification, compare-and-swap, consistency checks, retry idempotency, fork rejection and rollback rejection. It is explicitly process-local and is not production security. The service must authenticate the remote anchor channel (for example, mutual TLS with pinned service identity) and the anchor must pin the Witness public key independently.

### Dedicated database binding

Witness schema migration v3 binds a dedicated Witness database to exactly one `log_id`, Witness key ID and public key. This is required because account/event records are not partitioned by log ID. Starting a second log or replacing the signing key without a separate, reviewed key-rotation migration now fails closed. The current implementation does not yet support production Witness key rotation.

**Not implemented:** no production account-anchor adapter, production global tree-head anchor adapter, remote Witness-of-Witness endpoint, separate anchor database, append-only external ledger, external checkpoint gossip or anti-rollback backup system exists yet. The interface and test fake do not prove production independence.

## 5. Tests and local verification

New tests cover:

- valid issuer attestation and first-device proof;
- modified account mapping with stale issuer signature;
- invalid device proof even when re-signed by the issuer;
- wrong Witness, expired attestation and non-canonical encoding;
- idempotent and conflicting bootstrap registration in memory/file state;
- HTTP registration → envelope append → nonce-bound checkpoint round trip;
- invalid raw root-only registration, cleartext non-loopback requests, missing readiness config, bad content-type and oversized bodies;
- PostgreSQL migration idempotency, registration conflicts, envelope append, concurrent next-version writers, service reconstruction, simulated DB rollback, anchor outage and exact retry reconciliation (PostgreSQL-tagged integration test).

The complete local verification command is:

```sh
bash tools/verify-local.sh
```

Local checks completed successfully on this source line:

- all ordinary Go unit tests;
- Go race detector;
- `go vet`;
- default development API build;
- 60 standalone cryptographic contract tests;
- full-SHA GitHub Actions pin audit for all three workflows.

**Not run / not passed:** `go test -tags postgres` and the live PostgreSQL integration suite. This environment could not download `github.com/lib/pq v1.12.3` because DNS resolution for `proxy.golang.org` failed; no local PostgreSQL or Docker/Podman service was available. The PostgreSQL integration test is present in source but remains unverified until the real CI PostgreSQL job passes.

Android Gradle, exact pinned Maven dependency resolution, physical Android Keystore tests and direct Android-to-Witness tests were not run.

## 6. Remaining acceptance gates before 08K can be called complete

- [ ] Implement and operate a real Enrollment Authority with independently governed account allocation and bootstrap attestation signing.
- [ ] Define issuer key IDs, distribution, rotation, overlap and emergency revocation procedure; pin trust configuration in the Witness deployment.
- [ ] Implement the per-account MonotonicAnchor as an independently administered service/storage/backup failure domain.
- [ ] Implement the global TransparencyTreeAnchor as a separately authenticated monotonic service, with its own persistence and backup domain.
- [ ] Provision a dedicated Witness PostgreSQL instance and least-privilege migration/runtime roles.
- [ ] Provide a deployment executable/configuration, TLS identity and operational secrets/KMS integration.
- [ ] Run the PostgreSQL-tagged integration suite against a real disposable PostgreSQL service in CI.
- [ ] Test multi-process/multi-instance concurrency, uncertain commit, crash, stale database restore, anchor outage and recovery drills.
- [ ] Integrate a real KMS/HSM Ed25519 signer; verify key identity, audit and rotation behavior.
- [ ] Add distributed rate limits, monitoring, alerting and secret-free logs.
- [ ] Implement Android's pinned Witness trust configuration and direct checkpoint client; fail closed before installing recovered keys.
- [ ] Complete physical-device recovery tests and independent security review.

## 7. Product claims and release boundary

This implementation does **not** enable production anti-rollback protection. It does **not** complete Milestone 08, does not implement MLS or one-to-one messaging E2EE, and does not make KEEL safe for personal conversations. FileWitness remains development-only. SQLWitness and its external anchor are source components awaiting live integration and independent deployment.

## 8. Standards review and the next transparency boundary

A focused review of the IETF specifications narrows two important claims:

- [RFC 9162 — Certificate Transparency v2](https://www.rfc-editor.org/rfc/rfc9162.html) uses Merkle trees, signed tree heads, inclusion proofs and consistency proofs to make append-only log behavior auditable. It also warns that a log can present inconsistent views to different clients; comparing signed heads through gossip/independent monitors is needed to expose that class of behavior. RFC 9162 is a design reference here, not a drop-in KEEL protocol.
- [RFC 9420 — Messaging Layer Security](https://www.rfc-editor.org/rfc/rfc9420.html) specifies asynchronous group key establishment with forward secrecy and post-compromise security for groups. It does not by itself select or implement KEEL's one-to-one messaging protocol. The 1:1 and group protocol decisions remain separate.

The current 08K design has a per-account monotonic head plus an independently operated anchor. This can detect a stale/rolled-back primary Witness database **only if the anchor is genuinely independent and honest**. It is not a public verifiable Merkle transparency log, does not provide inclusion/consistency proofs, and cannot independently expose a malicious anchor that equivocates between clients.

### Follow-on: 08L — Witness Transparency & Consistency

08L has since advanced beyond primitives. The source contains `witnessmerkle.SQLLog`, schema v2 durable leaves/nodes/frontier/signed heads, schema v3 single-log/single-key binding, bounded legacy history backfill, same-transaction event+Merkle appends, global `TransparencyTreeAnchor` contract, and tree-head/inclusion/consistency endpoints. The external production anchor implementation, live PostgreSQL verification, monitors/gossip and Android pinned-tree-head client remain outstanding. See `docs/MILESTONE_08L_WITNESS_TRANSPARENCY_BN.md` and `docs/SECURITY_REVIEW_08L_CAREFUL_2026-12-10_BN.md`.

Do not claim full Certificate-Transparency-style transparency until these components are deployed and multi-client consistency has been tested. See `docs/MILESTONE_08L_WITNESS_TRANSPARENCY_BN.md`.
