# KEEL — Project status brief (11 December 2026)

## Executive status

KEEL has a substantial Android prototype and Go backend source foundation. Account/device flows, development persistence, a PostgreSQL repository/runtime path, root-authorized recovery, Recovery Envelope handling, and a Recovery Witness proof-of-concept exist in source. The app is **not yet a production secure messenger**: real PostgreSQL verification, Android builds/device tests, client-side messaging E2EE, complete Recovery Kit UX/orchestration, independent Witness deployment, cloud archive provider integration and end-to-end Android workflow are outstanding.

## Milestone ledger

| Stage | Current state | What exists | Important unfinished work |
|---|---|---|---|
| Phase 0 — product/security specification | Design baseline prepared | Product goals, privacy principles, threat model, architecture and release gates | Revisit against implementation; independent security review |
| Phase 1 — Android foundation | Prototype source exists | Kotlin/Compose Inbox, Spaces, Vault and Account shell; design system; no-network demo state | Android Studio build, emulator/physical-device UI verification, final brand/package identity |
| Milestone 02 — identity/device backend | Backend foundation exists | Account bootstrap, username, device signing keys, challenge-response sessions, device management, opaque mailbox | Phone verification, passkeys, contact UX, Android API integration and production abuse controls |
| Milestone 03 — development persistence | Implemented for development | Single-instance file store, atomic snapshot, permissions, locking, restart tests | Replace with live production database; file snapshot is plaintext-at-rest and not horizontally scalable |
| Milestone 04 — data continuity/archive design | Design + validation source | Delivery/archive separation, chunk upload validation, quota and schema draft | Real object storage, client encryption, replicas, repair, restore/export and drills |
| Milestone 05 — PostgreSQL repository | Source implementation | `database/sql` repository, transactional operations, embedded checksum migrations, scripted SQL tests | Live PostgreSQL tests and operational verification |
| Milestone 06 — recovery backend | Backend implementation | Legacy device recovery and newer root-authorized V2 recovery flows | Android UI/client orchestration, trusted-device transfer and real-device tests |
| Milestone 07 — PostgreSQL runtime | Code/CI path prepared; not live-verified | `KEEL_DATABASE_URL`, PostgreSQL-tagged driver, TLS policy, startup ping, migrations, readiness, concurrency and HTTP recovery test suite; 07C/07D hardening | Successfully resolve driver and pass PostgreSQL 18.7 CI; verify backup/restore, production config and deployment controls |
| Milestone 08A–08J — crypto/recovery foundation | Partial source implementation | Account Root + Archive Root key separation, AES-GCM/HKDF recovery envelope, Ed25519 root authorization, Recovery Kit codec adapter, root-signed envelope upload/restore, signature persistence, Memory/File Witness PoCs | MLS/E2EE, actual Android integration/build/device tests, complete Recovery Kit UX, independent production Witness, full recovery drill and audit |
| Milestone 08K — Witness service engineering | First local source slice implemented; not deployed | Signed bootstrap-attestation contract with issuer key-ID pinning, strict HTTP handler, SQLWitness source, required independent MonotonicAnchor interface, root-signed checkpoint request proof, signed Witness key ID and PostgreSQL-tagged integration tests | Real Enrollment Authority, external anchor implementation, dedicated independent database, KMS/HSM, deployable service, Android direct client, live PostgreSQL/rollback tests and independent audit |
| Milestone 08L — Witness transparency | Durable SQL Merkle source plus standalone Global Anchor service code; neither live DB verified nor wired into API bootstrap | RFC 9162-style Merkle core; PostgreSQL v2 leaves/nodes/frontier/signed heads; v3 one-log/one-key DB binding; atomic event+leaf transactions; bounded legacy backfill; tree-head/inclusion/consistency API; V2 nonce-bound anchor receipts; standalone `treeanchor` service with separate Ed25519 key, SQL state/history, consistency-proof audit, CAS, HTTPS/mTLS API/client and runtime singleton lock | Live PostgreSQL migration/role/trigger/CAS/advisory-lock/history tests; wire HTTPClient into `cmd/api`/SQLWitness; physically independent deployment; KMS/HSM; monitors/gossip; Android pinned-key + nonce + rollback-resistant persistence; certificate lifecycle; backup/restore and external audit |
| Milestone 09 — Cloud Archive Engine | Architecture/contract only | Archive design, upload-validation contract, schema drafts and storage cost research | Real provider adapter, ciphertext upload/download, resumable multipart, quota reservations, replicas, integrity repair, versioning, restore and export |
| Milestone 10 — Android integration | Partial UI/crypto source | Compose shell, device-key and local Vault/recovery helper sources | Real auth, message send/receive, E2EE, Recovery Kit UX, Witness client, archive sync/restore, notifications and two-device tests |

## Local source verification performed on the latest working source tree (11 December 2026)

- `go test ./...` — passed.
- Go race detector — each package passed sequentially (`go test -race -count=1 -timeout=90s <package>`). A single all-packages parallel invocation exceeded the execution environment time limit; serial package runs completed successfully.
- `go vet ./...` — passed.
- Development API build — passed.
- Cryptographic self-tests — 60 checks passed (32 Recovery/Device Envelope, 8 canonical root-recovery payload, 20 Ed25519 signer/upload contract).
- GitHub Actions full-SHA pin audit — passed for 3 workflow files.
- Workflow YAML parsing — passed for 3 workflow files.
- 08L Merkle tests — exhaustive inclusion and consistency property tests for tree sizes through 96 leaves, plus signed-tree-head tampering and rollback tests passed.
- Global transparency anchor reference tests — signed-head pinning, consistency-based advance, exact retry idempotency, stale-CAS rejection, fork/rollback rejection and fail-closed outage behavior passed.
- New `internal/treeanchor` focused unit tests — service binding, fresh nonce receipts, CAS advance, idempotent retry, fork/stale-CAS rejection, clock rollback, corrupt receipt rejection and proof-chain history verifier passed.
- New Anchor HTTP tests — TLS 1.3 mTLS success, missing client certificate rejection, unapproved certificate fingerprint rejection, HTTPClient HTTPS requirements and request/response contract passed.
- New CLI tests — Ed25519 PKCS#8 key file permissions, symlink rejection, numeric loopback enforcement and fingerprint parsing passed.
- `cmd/tree-anchor` and `cmd/tree-anchor-migrate` default (driver-stub) binaries build; their actual PostgreSQL mode requires `-tags postgres` and the real driver.
- Signed tree-head timestamp canonicalization test — passed; signed timestamps are floored to PostgreSQL TIMESTAMPTZ microsecond precision before signing.
- PostgreSQL checkpoint lock-order review — checkpoint reads now lock global Merkle state before account rows, matching append ordering.
- Witness schema migration v3 — source now binds one dedicated database to one log ID and one Witness signing key; multi-log or unreviewed key replacement is rejected.
- Legacy Witness event backfill now uses 256-entry keyset-paginated batches rather than allocating the entire history in memory; a PostgreSQL-tagged integration case covers more than one batch.
- Careful security review fixed global-tree rollback boundary, timestamp canonicalization, lock order, DB instance binding and unbounded backfill allocation. See `docs/SECURITY_REVIEW_08L_CAREFUL_2026-12-10_BN.md`. The external Anchor implementation and its residual risks are documented in `docs/MILESTONE_08L_EXTERNAL_GLOBAL_ANCHOR_BN.md`, `docs/SECURITY_REVIEW_08L_EXTERNAL_ANCHOR_2026-12-11_BN.md` and `docs/WITNESS_GLOBAL_ANCHOR_RUNBOOK_BN.md`.
- Witness transparency HTTP tests — signed tree-head, inclusion and consistency response serialization passed; Memory/File reference stores correctly return 503 because they do not provide a durable transparency log.
- `go test -tags postgres -run '^$' ./...` — compile-only passed using a temporary local blank `github.com/lib/pq` package to satisfy imports. This does not test or validate the real PostgreSQL driver.
- Actual PostgreSQL-tagged driver build/test — not passed: the required `github.com/lib/pq` module could not be downloaded because the environment could not resolve `proxy.golang.org`.
- No PostgreSQL, Docker/Podman, `psql` or `postgres` binary was available in this local execution environment; therefore live PostgreSQL migration, history backfill, concurrency, restart and proof-serving integration were not run.
- Android Gradle build, pinned Maven dependency resolution and Android Keystore physical-device tests were not run.

The merged 07D source line reconciles Milestone 07C's migration-ledger and PostgreSQL HTTP recovery test improvements with Milestone 08J's durable local Witness code. It remains the canonical baseline; the current working source adds 08K and the 08L durable SQL Merkle transparency/proof-API slice on top. Older 08J/07C archives should not be used independently as the latest source.

## Repository delivery status

The public repository `maddenmegan/keel-secure-messenger` was inspected. Its `main` branch contains only a 23-byte README and one initial commit. No source, tests, migrations or workflows are present there. GitHub rejected branch creation with HTTP 403 (`Resource not accessible by integration`); no branch, issue, commit or pull request was created. The current merged source therefore remains in the project source archive and Library files until repository write access is restored and the source is imported.

## Next execution order

1. Restore GitHub Contents write permission and import the merged 07D source into the dedicated KEEL repository.
2. Run the PostgreSQL 18.7 backend workflow; fix actual CI failures and confirm a green live integration run before calling Milestone 07 complete.
3. Finish Milestone 08K: deploy a separate Enrollment Authority and independent MonotonicAnchor, provision the dedicated Witness database, integrate KMS/HSM, run PostgreSQL/rollback tests, then connect Android directly to the Witness. The current local 08K source slice is not a completed service.
4. Finish the MLS implementation decision and two-device one-to-one E2EE path; do not claim end-to-end encryption before interoperability and client integration tests pass.
5. Finish Milestone 08L by implementing/deploying the external global `TransparencyTreeAnchor`, running live PostgreSQL migration/backfill/concurrency/whole-snapshot rollback tests, deploying independent monitors/gossip, integrating the Android pinned-tree-head client, and running split-view/rollback tests.
6. Finish the reviewed 1:1 E2EE engine decision and two-device messaging integration; then MLS group messaging.
7. Complete Milestone 09 provider-backed encrypted archive, replica/repair and restore/export workflows.
8. Complete Milestone 10 real Android account/chat/recovery/archive integration, then run two-device, reboot, revocation, restore and security tests.


## Milestone 08K implementation update

The current source contains a versioned Enrollment Authority bootstrap-attestation contract with pinned issuer and issuer-key IDs. It binds account ID and username, a unique bootstrap event, the first device's identity public key, the separate device signing public key, the Account Root Public Key, the original V2 device proof and a short validity window. The issuer's signature is the authority for the initial account-to-device allocation; it must be independently governed.

A new strict HTTP handler exposes registration, envelope append and checkpoint routes. Checkpoint requests require both a fresh 256-bit nonce and proof of possession of the recovered Account Root Key; the signed checkpoint includes a stable Witness key ID. A new SQLWitness stores account-root bindings, latest envelope heads and event rows in a dedicated PostgreSQL schema. It requires an external MonotonicAnchor and fails closed for checkpoint issuance when the external head is absent, unavailable or mismatched. The actual external anchor and issuer service are not yet implemented.

The ordinary local verification script passes, including unit/race tests, vet, development build, 60 crypto self-tests and workflow SHA pin audit. The PostgreSQL-tagged Witness integration test is prepared but not run due the unavailable `github.com/lib/pq` module download and lack of a local PostgreSQL server. No production Witness is deployed, and there is no Android direct-to-Witness client. See `docs/MILESTONE_08K_IMPLEMENTATION_BN.md` for exact scope and remaining gates.


## Deep standards review note

RFC 9162 is the design reference for Merkle inclusion/consistency proofs and signed tree heads. It does not make a log immune to split-view behavior: independent monitors/gossip or multiple Witness comparisons are needed to expose inconsistent views. RFC 9420 is the MLS group protocol standard; 1:1 messaging protocol selection remains a separate Milestone 08 decision. KEEL's signed tree-head binary profile is project-specific and is not advertised as full Certificate Transparency v2 interoperability.


## Milestone 08L durable transparency update

The latest source now includes `witnessmerkle.SQLLog` and Witness schema migration v2. PostgreSQL stores canonical public event leaves, perfect-subtree nodes, a compact append frontier and historical Ed25519-signed tree heads. A Witness event and its leaf/frontier/head update are committed in the same transaction; the log-state row is locked before event sequence allocation to preserve a total order across concurrent account writes. Existing v1 event history is backfilled only when the v2 Merkle store is entirely empty. Partial or inconsistent history, index gaps, frontier mismatch, root mismatch or signed-head mismatch fail closed.

`GET /v1/tree-head`, `GET /v1/proofs/inclusion` and `GET /v1/proofs/consistency` now expose persisted proof material through the strict HTTPS/rate-limited Witness HTTP handler. Every read requires a fresh client-generated 32-byte nonce. The independent anchor signs a V2 receipt binding that nonce and the exact Witness-signed head digest; responses include the anchor receipt and required proof-to-anchor material. Clients must pin both Witness and anchor keys and persist the last accepted sequence/tree head in rollback-resistant storage. Memory/File reference states return 503 for these routes. The dedicated API contract is in `docs/WITNESS_TRANSPARENCY_API_V1.md`.

The current source requires a separate global `TransparencyTreeAnchor` contract in addition to the 08K per-account anchor. SQLWitness readiness, append reconciliation, checkpoint issuance and proof serving fail closed when that dependency is absent or mismatched. Client-facing transparency reads carry a fresh nonce-bound external receipt and verify its transition against the just-reconciled base head. The only in-repository implementation is process-local `MemoryTransparencyTreeAnchor`, which is test/development-only; there is no production remote anchor adapter or independent deployment yet. Therefore global anti-rollback is **not deployed or production-verified**. Independent monitors/gossip, Android receipt verification and rollback-resistant last-head persistence remain mandatory release gates. Public leaf metadata (opaque account IDs, event types, digests and timestamps) also needs a production privacy/correlation review.



## সর্বশেষ careful 08L security update — nonce-bound anchor receipts

সর্বশেষ local source review-এ দেখা গেছে, শুধু server-এর external anchor check যথেষ্ট নয়: API response-এ client নিজে যাচাই করতে পারে এমন independent anchor receipt থাকতে হবে, এবং পুরোনো valid receipt replay-ও ঠেকাতে হবে। এজন্য receipt canonical format V2 করা হয়েছে। প্রতিটি tree-head/inclusion/consistency read endpoint এখন client-generated 32-byte nonce বাধ্যতামূলক করে; external anchor-এর signature exact nonce ও Witness-signed tree-head digest bind করে। API response-এ anchor receipt, latest anchored tree head এবং প্রয়োজনীয় target-to-anchor consistency proof থাকে। Wrong nonce-এ receipt replay local tests-এ reject হয়েছে। SQLWitness fresh receipt-কে just-reconciled anchor sequence/head-এর সঙ্গে consistency-check করে।

এটি এখনো production deployment নয়: external nonce-signing anchor adapter/service নেই; শুধু process-local Memory reference implementation আছে। Android client-কে Witness এবং anchor key আলাদাভাবে pin করতে হবে, প্রতিটি request-এ fresh nonce তৈরি করতে হবে, receipt/head/proofs যাচাই করতে হবে এবং সর্বশেষ accepted tree size/root/sequence rollback-resistant storage-এ রাখতে হবে। Independent monitor/gossip ছাড়া split-view resistance সম্পূর্ণ নয়।


## অতিরিক্ত careful-review regression — historical proof বনাম latest anchor

HTTP test fixture-এ এখন দুইটি আলাদা tree head ব্যবহৃত হয়: client size-1 historical head-এর inclusion/consistency proof চায়, অথচ global anchor ইতিমধ্যে size-2 head-এ পৌঁছেছে। Test যাচাই করে historical head-এর Witness signature ও inclusion proof, latest size-2 head-এর Witness signature, nonce-bound anchor receipt-এর latest head-এ binding এবং size-1 থেকে size-2 consistency proof। এতে API response ভুল করে receipt-কে historical target head-এর সঙ্গে bind করলে regression ধরা পড়বে। এই পরীক্ষা local HTTP/reference-anchor contract test; live PostgreSQL বা production anchor deployment verification নয়।
