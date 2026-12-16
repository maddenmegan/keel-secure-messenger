# KEEL Witness server — local verification record (11 December 2026)

## Current source verification

Commands executed from the current source tree:

- `go test ./...` — passed after the Witness runtime/least-privilege/advisory-lock changes.
- `go vet ./...` — passed.
- PostgreSQL-tagged package compile-only: `go test -modfile=zz_verify.mod -tags postgres -run '^$' ./...` — passed using a temporary local placeholder module for `github.com/lib/pq`; repository `go.mod` and `go.sum` checksums were verified unchanged, and temporary modfiles were removed.
- `cmd/witness` and `cmd/witness-migrate` are now included in `tools/verify-local.sh` development build step.

The `postgres` placeholder compile is strictly compile-only. It does not include the real pq driver behavior, connect to PostgreSQL or execute tagged SQL tests.

## Tests added/prepared for a real PostgreSQL environment

`backend/internal/recoverywitness/sql_integration_test.go` now exercises, when `KEEL_TEST_DATABASE_URL` points to a disposable loopback database named `*_test`:

- idempotent v1-v4 migration and exact schema/checksum/trigger verification;
- rejection of schema-owner/superuser as runtime role;
- creation of a temporary least-privilege runtime role with the documented grants;
- `VerifySQLWitnessRuntimeRole` and `VerifySQLWitnessSchema` under that role, including owner and CREATE/TEMPORARY denial;
- singleton session advisory lock exclusivity, ownership check and release;
- SQLWitness readiness, account registration and envelope append using the limited runtime grants;
- explicit rejection of attempts to rewrite immutable root public key or delete event history;
- issuer trust history verification, CAS update and shared verification lease under the restricted role;
- existing concurrent account appends, envelope version CAS, restart, Merkle proofs, database rollback and bounded history backfill checks.

These tagged tests have not been run against a live PostgreSQL instance in this environment.

## What was not verified

- No PostgreSQL server/client (`postgres`, `pg_ctl`, `psql`) or Docker/Podman runtime is available in the current environment.
- Real `github.com/lib/pq` download was unavailable due the previously observed network/DNS restriction.
- No independent service processes/real mTLS certificate deployment was launched with all four dependencies.
- No KMS/HSM, Android Gradle/device/Keystore, MLS interoperability, cloud archive provider or production monitoring tests.

## Reproducibility gate

On a machine with PostgreSQL and network/module cache available:

1. Create a disposable loopback database named `*_test` whose owner can create/drop test roles.
2. Set `KEEL_TEST_DATABASE_URL` to that database URL.
3. Run `go test -tags postgres ./internal/recoverywitness -run TestSQLWitnessLifecycle -count=1`.
4. Run the tagged PostgreSQL integration tests for Account Anchor, Global Tree Anchor and Enrollment Authority separately.
5. Save server version, database role grants, logs and test exit status with the release artifacts.

Do not report the PostgreSQL acceptance gate as passed until step 3 and all related service integration tests actually run against PostgreSQL.

## Aggregate-script note

A full `bash tools/verify-local.sh` invocation was attempted after the Witness service changes. It completed the Go unit-test stage and all package race-test stage, then exceeded the container's 300-second command limit during the `go vet` stage. This aggregate invocation is **not** recorded as a successful full-script run. The final source snapshot was then checked in separate commands: `go test ./...`, targeted race tests for the changed `recoverywitness`, `witnessmerkle`, `cmd/witness` and `witnesshttp` packages, and `go vet ./...` all passed. All ten development command binaries built, the 60 cryptographic self-tests passed, all three workflow files passed the full-SHA pin audit and YAML parsing. The PostgreSQL-tagged compile-only check also passed with a temporary placeholder driver, with `go.mod`/`go.sum` unchanged.


## Post-review follow-up — database TEMPORARY ACL (11 December 2026)

- Found a deployment mismatch: `VerifySQLWitnessRuntimeRole` rejects database `TEMPORARY`, while PostgreSQL commonly grants it to `PUBLIC` on newly created databases. The previous Witness runbook did not call out that inherited ACL.
- Updated `docs/WITNESS_SERVICE_RUNBOOK_BN.md` to require the dedicated Witness database owner/superuser to run `REVOKE TEMPORARY ON DATABASE keel_witness FROM PUBLIC` before runtime-role validation.
- Updated the PostgreSQL-tagged Witness fixture: it revokes the default PUBLIC grant on the disposable `*_test` database, confirms the role has no `TEMPORARY`, temporarily grants that privilege to the runtime role and asserts rejection, then revokes it and asserts the exact least-privilege role is accepted.
- Updated `.github/workflows/backend.yml` to build `cmd/enrollment-authority-migrate`, `cmd/witness`, and `cmd/witness-migrate` with `-tags postgres` in the PostgreSQL integration job.
- Local checks executed after the change: `gofmt`, `go test ./...`, `go test -race ./internal/recoverywitness`, `go vet ./...`, `go test -tags postgres -run '^$' ./...` and `go vet -tags postgres ./...` passed. PostgreSQL-tagged compilation/vet used a temporary local placeholder for `github.com/lib/pq`; this is not a live driver or SQL integration test. Repository `go.mod` and `go.sum` were not changed.
- Not executed: actual PostgreSQL migration/privilege/concurrency tests, because no PostgreSQL server/container runtime or real driver was available in this environment.

- `tools/verify-local.sh` was run after the first version of the privilege follow-up. Its Go unit, sequential race, vet and development-binary phases completed, but the aggregate command exceeded the 300-second execution cap during the crypto phase. The crypto self-test script was run independently immediately afterward and passed all 60 checks; the GitHub Actions full-SHA audit and YAML parse also passed independently.
- A clean source archive was generated with build binaries excluded, SHA-256 verified, extracted into a separate directory, and its `go test ./...` and `go vet ./...` checks passed.
