# KEEL — Secure Messenger

KEEL is an Android-first, privacy-focused messenger project. The current source tree contains an early Jetpack Compose application shell and a Go backend foundation. It is an engineering prototype, **not a production-ready secure messenger**.

## Current engineering baseline

- Canonical backend/source line: Milestone 07D, reconciled with 08J, then extended by the 08K Account Anchor and Enrollment Authority slices and 08L transparency work.
- Current local additions: 08K independent per-account `MonotonicAnchor` service/client; Enrollment Authority core service, SQL idempotency store, development HTTPS+mTLS server/key generator, offline-root-signed issuer trust bundles, emergency key revocation and Witness trust high-water history; source-level `cmd/api` v2 bootstrap orchestration via the Authority and Witness HTTPS clients; runnable development-only `cmd/witness` with inbound mTLS and fingerprint enforcement, dedicated SQL runtime-role verification, singleton lock and separate `cmd/witness-migrate`; 08L durable SQL-backed Merkle transparency log, signed tree-head history, inclusion/consistency proof API, V2 nonce-bound anchor receipts and a standalone development Global Anchor service.
- Current backend: account/device bootstrap, challenge-response sessions, development persistence, PostgreSQL runtime/repository source, recovery-envelope APIs and Witness reference/service source.
- Current Android app: Compose prototype and recovery/key-management source adapters. Android integration and physical-device verification remain outstanding.

## Important security status

- One-to-one messaging E2EE is **not implemented**.
- MLS group messaging is **not integrated**.
- PostgreSQL source and integration tests are present, but live PostgreSQL acceptance has not yet been completed. The Witness database runbook now explicitly revokes PostgreSQL's common default `TEMPORARY` privilege from `PUBLIC`; the tagged fixture checks that the Witness runtime verifier rejects this privilege when accidentally re-granted.
- The Recovery Witness is not deployed in an independent production failure domain. `cmd/witness` is now a runnable **development-only** service source: it requires TLS 1.3, a verified client CA, exact client-certificate SHA-256 allowlist, separate Account/Global Anchor mTLS clients, a pinned Global Anchor key, exact v1-v4 schema verification, a dedicated non-owner SQL runtime role and a singleton database lock. A separate `cmd/witness-migrate` uses the schema-owner role. The API has source-level `/v2/accounts/bootstrap` orchestration with HTTPS clients for the Enrollment Authority and Witness, strict attestation binding, Witness-before-account-write ordering, exact idempotent retry checks, and dependency readiness. PostgreSQL row-lock clauses that may require broad table UPDATE grants were replaced by transaction advisory locks so the runtime role can retain column-scoped UPDATE. However, live PostgreSQL acceptance has not been run, and the service rejects production mode: KMS/HSM signer, offline root ceremony, external trust-state backup anti-rollback anchor, distributed abuse controls, production monitoring and independent infrastructure remain outstanding. The Account Anchor runtime database role remains restricted to version/digest/timestamp column updates and cannot rewrite the immutable root binding.
- The 08L source requires a separate global `TransparencyTreeAnchor`. A standalone service/SQL store/HTTP adapter is present, with independent receipt signing, CAS, append-only history verification and mandatory mTLS. The development-only `cmd/witness` now injects its Account Anchor and Global Tree Anchor HTTPS clients into `SQLWitness`, but no physically independent deployment or live PostgreSQL acceptance exists. KMS/HSM, independent monitors/gossip, Android receipt verification and rollback-resistant tree-head persistence remain outstanding.
- Cloud archive provider integration and end-to-end Android workflows are not complete.

Do not use this build for private or sensitive conversations and do not advertise it as E2EE or production secure.

## Local backend checks

From the repository root:

```bash
bash tools/verify-local.sh
```

The script runs Go unit tests, per-package race tests, `go vet`, the development API build, standalone crypto self-tests and GitHub Actions full-SHA pin checks. It does not prove live PostgreSQL, Android, cloud-storage or production security behavior.

To run a real PostgreSQL integration suite when the required Go module can be downloaded and PostgreSQL/Docker is available, see `docs/MILESTONE_07_BN.md` and the backend CI workflow.

## Project documents

- `docs/PROJECT_STATUS_2026-12-11_BN.md` — current project status and roadmap.
- `docs/MILESTONE_08K_WITNESS_SERVER_BN.md` — Witness standalone service and server-side mTLS/SQL runtime gates.
- `docs/WITNESS_SERVICE_RUNBOOK_BN.md` — development build, dedicated PostgreSQL runtime role grants, key/certificate configuration and startup.
- `docs/SECURITY_REVIEW_08K_WITNESS_SERVER_2026-12-11_BN.md` — scoped Witness server security review and release blockers.
- `docs/LOCAL_VERIFICATION_08K_WITNESS_SERVER_2026-12-11.md` — local verification and unrun live PostgreSQL acceptance tests.
- `docs/SECURITY_REVIEW_08K_WITNESS_DB_ACL_FOLLOWUP_2026-12-11_BN.md` — PostgreSQL default `PUBLIC TEMPORARY` privilege mismatch, runbook/test correction and remaining live acceptance gate.
- `docs/MILESTONE_08K_IMPLEMENTATION_BN.md` — Witness service engineering slice.
- `docs/MILESTONE_08K_ACCOUNT_ANCHOR_BN.md` — independent per-account MonotonicAnchor service, SQL schema, least-privilege column grants, mTLS API and remaining acceptance gates.
- `docs/LOCAL_VERIFICATION_08K_ACCOUNT_ANCHOR_2026-12-11.md` — current local verification evidence and PostgreSQL/Android limitations.
- `docs/MILESTONE_08K_ENROLLMENT_AUTHORITY_BN.md` — Enrollment Authority service, idempotent attestation, offline-root issuer bundles and rotation/revocation protocol.
- `docs/MILESTONE_08K_ENROLLMENT_AUTHORITY_SERVER_BN.md` — development HTTPS server, strict enrollment HTTP API and production gates.
- `docs/ENROLLMENT_AUTHORITY_HTTP_RUNBOOK_BN.md` — environment variables, development key generation, migration/runtime role, mTLS and endpoint behavior.
- `docs/MILESTONE_08K_AUTHORITY_API_INTEGRATION_BN.md` — API v2 bootstrap orchestration, Witness registration ordering, idempotent retry and readiness behavior.
- `docs/LOCAL_VERIFICATION_08K_AUTHORITY_API_INTEGRATION_2026-12-11.md` — E2E in-memory HTTPS tests, mTLS handshake and local verification evidence.
- `docs/SECURITY_REVIEW_08K_ENROLLMENT_AUTHORITY_SERVER_2026-12-11_BN.md` — server threat review and remaining high-priority risks.
- `docs/LOCAL_VERIFICATION_08K_ENROLLMENT_AUTHORITY_SERVER_2026-12-11.md` — tests, build evidence and live PostgreSQL/production limitations.
- `docs/SECURITY_REVIEW_08K_ENROLLMENT_AUTHORITY_2026-12-11_BN.md` — scope-limited security findings, shared verification lease and residual risks.
- `docs/LOCAL_VERIFICATION_08K_ENROLLMENT_AUTHORITY_2026-12-11.md` — test evidence and live PostgreSQL limitations.
- `docs/MILESTONE_08L_WITNESS_TRANSPARENCY_BN.md` — durable Merkle transparency implementation and remaining gates.
- `docs/SECURITY_REVIEW_08L_CAREFUL_2026-12-10_BN.md` — careful review findings and disposition.
- `docs/WITNESS_TRANSPARENCY_API_V1.md` — tree-head and proof endpoint contract.
- `docs/MILESTONE_08L_EXTERNAL_GLOBAL_ANCHOR_BN.md` — separate Global Anchor service implementation and acceptance gates.
- `docs/WITNESS_GLOBAL_ANCHOR_RUNBOOK_BN.md` — development PostgreSQL/mTLS runbook and deployment caveats.
- `docs/SECURITY_REVIEW_08L_EXTERNAL_ANCHOR_2026-12-11_BN.md` — scope-limited security review and residual risks.
- `docs/LOCAL_VERIFICATION_08L_EXTERNAL_ANCHOR_2026-12-11.md` — local test evidence and environment limitations.
- `docs/PHASE_0_TECHNICAL_SPEC.md` — product/security architecture.
