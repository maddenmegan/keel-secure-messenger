# KEEL 08K Account Anchor — Local verification report

**Date:** 11 December 2026  
**Scope:** Source implementation, least-privilege SQL contract, service/HTTP behavior, local Go verification.  
**Status:** Local source checks passed; PostgreSQL and production acceptance remain open.

## Full local verification script

`bash tools/verify-local.sh` completed successfully on the current source tree.

- `go test ./...` — passed.
- Sequential race detector — passed for every Go package in the repository.
- `go vet ./...` — passed.
- Development builds — passed for `cmd/api`, `cmd/tree-anchor`, `cmd/tree-anchor-migrate`, `cmd/account-anchor`, and `cmd/account-anchor-migrate`.
- Cryptographic self-tests — 60 checks passed: 32 Recovery/Device Envelope, 8 Root Recovery Payload, 20 Bouncy Castle Ed25519 signer.
- GitHub Actions full-commit-SHA audit — passed for all 3 workflow files.

All three workflow YAML files also parsed successfully.

## PostgreSQL-tagged source check

The environment could not download the actual `github.com/lib/pq` module, because name resolution for `proxy.golang.org` failed. There was no local PostgreSQL server or Docker/Podman runtime available.

A temporary, empty local placeholder module was therefore used only to compile the PostgreSQL-tagged source and test fixtures:

- `go test -tags postgres -run '^$' ./...` with a temporary `-modfile` — compile-only pass; no tests ran.
- `go vet -tags postgres ./...` with the same temporary `-modfile` — pass.

The placeholder was temporary and was not added to `go.mod` or `go.sum`. This check does **not** validate the real PostgreSQL driver, execute SQL, or prove compatibility with a live database.

## Account Anchor integration test now prepared

`backend/internal/accountanchor/sql_integration_test.go` is guarded by `//go:build postgres` and requires `KEEL_TEST_DATABASE_URL` pointing to a disposable loopback database whose name ends in `_test`. The expanded lifecycle test is designed to:

1. Apply and verify the checksum migration, including a second idempotent migration run.
2. Create separate migration-owner and restricted runtime roles.
3. Verify the superuser/owner role is rejected and the restricted runtime role is accepted.
4. Grant state `UPDATE` only on `envelope_version`, `payload_digest`, and `updated_at`; confirm the runtime role cannot alter `root_public_key`.
5. Exercise immutable account root registration, exact retry, contiguous envelope advancement, stale/skipped/different-digest rejection, and concurrent same-version CAS contention.
6. Verify append-only history trigger behavior, database singleton locking and a restart-style full history audit.

This test fixture is **compile-only checked**, not run against PostgreSQL in this environment. All SQL behavior in the list above remains an acceptance gate for CI with a real server.

## Not verified

- Real PostgreSQL migration, role grants, column privileges, triggers, row locks, concurrent CAS, advisory lock and restart audit.
- The actual `lib/pq` tagged build and driver runtime.
- Production database separation, IAM, backup/restore, KMS/HSM, certificate lifecycle and monitoring.
- Enrollment Authority service and issuer-key lifecycle.
- Integration of the Account Anchor HTTP client into `SQLWitness` and `cmd/api`.
- Android Gradle build, Android Keystore, real devices, MLS/E2EE interoperability and two-device workflow.
- Cloud archive provider, replica, repair or restore integration.

## Release boundary

The per-account Account Anchor is a standalone source component and is not deployed. It closes a missing source implementation of `recoverywitness.MonotonicAnchor`, but does not complete Milestone 08K and does not make KEEL production-ready. Live PostgreSQL acceptance, an independently governed Enrollment Authority, genuine database/credential/backup separation, API/Witness wiring, Android verification and an independent security review remain required.
