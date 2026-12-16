# KEEL — Local Verification Report: 08L Durable Merkle Transparency

Date: 2026-12-10
Source baseline: Milestone 07D canonical source, plus 08K and 08L updates.

## Verified locally

The repeatable `bash tools/verify-local.sh` run completed successfully and verified:

- Go unit tests for all packages.
- Go race tests for all packages, run sequentially.
- `go vet ./...`.
- Development API binary build.
- 60 cryptographic self-tests (Recovery/Device Envelope: 32; Root Recovery Payload: 8; Bouncy Castle Ed25519 signer: 20).
- Full-commit-SHA audit for all 3 GitHub Actions workflows.

Additional checks:

- Workflow YAML files parsed successfully.
- The PostgreSQL-tagged package/test source compiled with a temporary local placeholder for the unavailable `github.com/lib/pq` package. This is compile-only evidence and is NOT a real PostgreSQL-driver build or integration test.
- 08L Merkle tests cover inclusion proofs, consistency proofs, signed tree heads, tamper rejection, and rollback/fork rejection. The current property suite exercises tree sizes through 96 leaves.
- Global `TransparencyTreeAnchor` reference tests cover signed-head verification, CAS, consistency proof validation, retry idempotency, stale-CAS/fork/rollback rejection, fail-closed outage behavior and nonce-bound receipt replay rejection.
- HTTP transparency API tests verify client-nonce requirements, returned anchor receipt signatures, exact nonce matching and proof-to-anchor material. A historical-proof regression uses a size-1 requested head and a size-2 externally anchored head; it independently verifies the old inclusion/consistency proof, both Witness-signed heads, the nonce-bound receipt against the later anchored head, and the old-to-anchor consistency proof.
- PostgreSQL timestamp microsecond canonicalization and global-before-account checkpoint lock ordering are covered/implemented.
- The PostgreSQL-tagged integration test now includes legacy history larger than one 256-event backfill batch; this test source compiles but was not executed without a live PostgreSQL service.
- Backfill is keyset-paginated in 256-event batches, and schema v3 binds one Witness database to one log ID and one signing key.

## Not verified in this environment

- Real `go test -tags postgres ./...` using the actual `github.com/lib/pq` driver. Go module proxy DNS resolution failed for `proxy.golang.org`.
- Live PostgreSQL migrations, SQL append/read/proof paths, concurrent writers, restart durability, or database rollback tests. No PostgreSQL server, Docker, Podman, `psql`, or `pg_ctl` is installed in this environment.
- Android Gradle/JUnit build, physical-device Android Keystore tests, MLS interoperability, KMS/HSM integration, or production Witness deployment.
- GitHub Actions CI execution or the GitHub Actions Pin Check app. No project source has been pushed to the public KEEL repository; connected GitHub write attempts have been rejected with HTTP 403.

## Important security boundary

The SQL-backed Merkle log now requires a separate global `TransparencyTreeAnchor` contract and fails closed if it is unavailable or mismatched. Client-facing read endpoints require a fresh 32-byte nonce and return a V2 anchor signature binding that nonce to the exact Witness-signed tree head. SQLWitness checks that receipt against its just-reconciled sequence/head transition. However, only a process-local test/development implementation is present; no independent production anchor adapter is deployed. Existing per-account monotonic envelope anchoring is not the same as global Merkle tree-head anchoring. Clients must also persist accepted tree-head state in rollback-resistant storage; split-view detection requires independent monitors/gossip or multi-witness comparison.

The public transparency proof API exposes limited event metadata (opaque account identifiers, event types, timestamps and digests); privacy review, authentication, abuse controls and deployment hardening remain required before public operation.

## Status

08L durable SQL/Merkle source implementation and careful-review fixes, including V2 nonce-bound anchor receipts, client-verifiable proof responses, and historical-head-to-later-anchor HTTP regression coverage: locally verified at the Go/source-test level. PostgreSQL-tagged source compile-only check passed with a placeholder driver; no live integration claim is made.
Live PostgreSQL verification, production external anchor, monitors/gossip, Android client and independent security review: pending.
