# KEEL — Milestone 07: PostgreSQL runtime integration

## Scope

Connect the durable PostgreSQL `Store` implementation to the development API process, apply migrations at startup, and make readiness reflect database reachability. Keep production mode disabled until the wider security and operational gates are complete.

## Implemented in source

- `cmd/api` selects PostgreSQL when `KEEL_DATABASE_URL` is set and rejects simultaneous `KEEL_DATA_DIR` configuration.
- PostgreSQL mode is included only in builds compiled with `-tags postgres`; the default local binary deliberately omits the network database driver.
- Driver: `github.com/lib/pq v1.12.3`, registered as `postgres`. This release supports the current Go 1.23 toolchain and the driver documents support for maintained PostgreSQL versions.
- DSN validation allows `sslmode=verify-full`; `sslmode=disable` is restricted to loopback development hosts. Less strict `require`/`prefer` modes are rejected.
- `connect_timeout=5` is added by default because database/sql can initiate connection attempts asynchronously outside an individual query context. Explicit values must be a single integer between 1 and 30 seconds.
- `application_name=keel-api` is added by default for database-side observability.
- Connection pool limits are validated and configured; connections have bounded lifetime and idle lifetime.
- Startup performs a bounded database ping, runs embedded migrations under a transaction-scoped PostgreSQL advisory lock, verifies prior migration names and SHA-256 checksums, and only then builds the SQL repository and starts HTTP serving.
- Migration `004_username_casefold_uniqueness.sql` adds a database-level unique index on `lower(username)` so username lookup semantics remain case-insensitive even if a future writer bypasses current API normalization.
- `/readyz` pings the store in PostgreSQL mode and returns 503 when the database is unavailable. `/healthz` remains a process health endpoint and does not claim database readiness.
- API shutdown closes the database pool after graceful HTTP shutdown.
- `compose.postgres-test.yaml` provides a disposable PostgreSQL 18.7 database for local development/integration tests.
- GitHub Actions has a PostgreSQL 18.7 service job that builds with the `postgres` tag, runs real repository/runtime integration tests, and runs race tests.

## Test coverage

Local, executed in this environment:

- `go test -count=1 ./...`
- `go test -race -count=1 ./...`
- `go vet ./...`
- Default development API binary build.
- Scripted `database/sql` tests for repository transactions, challenge one-time use, session/device handling, message recipient scoping, recovery transaction rollback, and migration behavior.
- URL/TLS policy and connection-pool validation tests.
- Migration ordering, lexical SQL splitting, checksum immutability, and transaction tests.

Not executed in this environment:

- `go test -tags postgres ./...`
- `go build -tags postgres ./cmd/api`
- Live PostgreSQL 18.7 integration and race tests.

Reason: this execution container has no PostgreSQL server, `psql`, `pg_ctl`, or Docker; it also cannot reach `proxy.golang.org` to download `lib/pq`. The tests and CI service configuration are present, but the real-driver/live-database result must not be represented as passed until CI or a workstation runs them.

## Local integration commands

From the repository root:

```bash
docker compose -f compose.postgres-test.yaml up -d --wait
cd backend
KEEL_TEST_DATABASE_URL='postgres://keel:keel_local_test_only@127.0.0.1:55432/keel_test?sslmode=disable' \
  go test -tags postgres -count=1 ./...
```

Run the API against the disposable DB:

```bash
KEEL_DATABASE_URL='postgres://keel:keel_local_test_only@127.0.0.1:55432/keel_test?sslmode=disable' \
KEEL_REGISTRATION_TOKEN='replace-with-a-random-secret-of-at-least-32-bytes' \
  go run -tags postgres ./cmd/api
```

When finished, stop the API and remove the disposable database only if it contains no data that must be kept:

```bash
docker compose -f compose.postgres-test.yaml down -v
```

## Explicit limitations

- `KEEL_ENV=production` is intentionally refused by the executable.
- Live PostgreSQL integration is not verified in this work session.
- No database backup/restore drill or failover test has been performed.
- Database-level least-privilege roles, managed-secret injection, production TLS CA rotation, and operational monitoring still need deployment-level work.
- Phone verification, passkeys, client-side E2EE, client-side Recovery Key envelope handling, and archive object storage are not complete.
- PostgreSQL stores only opaque mailbox payload bytes; the current client does not yet encrypt messages with a reviewed E2EE protocol.

## Version choice

PostgreSQL 18.7 is pinned for CI/test reproducibility. PostgreSQL 19.0 is now released and supported, but 18.7 is a deliberately conservative production-candidate baseline because it is a mature supported major line. Re-evaluate the pin before each release and keep to the latest minor/security release in the selected major line.


## Milestone 07C — migration history integrity

The migration runner now validates the complete applied ledger before running new migrations. It rejects removed historical migration files, renamed/changed applied migrations, and histories with an applied later version after an unapplied earlier version. Pending migrations remain one advisory-locked transaction. See `MILESTONE_07C_POSTGRESQL_INTEGRITY_BN.md`. The PostgreSQL-tagged HTTP integration suite now covers V2 bootstrap/login, signed envelope persistence across API/SQL-pool replacement, challenge-bound restore, root-authorized device recovery, session revocation and replay rejection. Live PostgreSQL execution remains pending until the CI PostgreSQL service job has actually run successfully.
