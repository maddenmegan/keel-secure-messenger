# KEEL — Milestone 05: PostgreSQL repository foundation

Date: 2026-12-09

## Outcome

The PostgreSQL persistence foundation is implemented in source:

- a driver-independent `database/sql` repository implements every method of `store.Store`;
- multi-statement account bootstrap and encrypted-mailbox insertion are transactional;
- authentication challenge consumption is a single conditional `UPDATE`, preventing two concurrent verifiers from consuming the same challenge;
- sessions are looked up only when unexpired and associated with a non-revoked device and non-disabled account;
- message acknowledgement is scoped to the authenticated recipient account and device;
- the migration runner embeds SQL files, serializes migration application with a transaction advisory lock, records SHA-256 checksums, and refuses changed applied migrations;
- migrations are parsed with a lexer that respects PostgreSQL string, identifier, comment and dollar-quote boundaries.

## Verification

The following local checks passed in this environment:

```bash
cd backend
go test ./...
go test -race ./...
go vet ./...
test -z "$(gofmt -l ./cmd ./internal ./migrations)"
```

Repository tests use a scripted `database/sql/driver` to verify repository query contracts, transaction commit/rollback paths and SQLSTATE mapping. Migration tests execute the migration runner against a scripted driver and parse all embedded SQL files.

## What this does not mean

This is not a live PostgreSQL integration test and not a production database deployment. The API binary still does not register a PostgreSQL driver or select the SQL store from environment configuration. No real database server is available in this build environment. The SQL implementation must be exercised against a real PostgreSQL service before runtime wiring is accepted.

The local toolchain is Go 1.23.2. The official `jackc/pgx` repository currently lists v5.11.0 as its latest release and states Go 1.25+ support. An automatic Go 1.25.5 toolchain download was attempted but the environment could not resolve `proxy.golang.org`; pinning an older driver simply to make this offline runner compile would be the wrong security decision. See <https://github.com/jackc/pgx/releases> and <https://github.com/jackc/pgx>.

For a new production deployment, PostgreSQL 18.7 is the conservative target chosen for this project. PostgreSQL 14 reached end-of-life on 2026-11-12. See <https://www.postgresql.org/support/versioning/> and <https://www.postgresql.org/about/news/postgresql-187-1712-1616-1520-1425-and-19-rc-2-released-3442/>.

## Next gated work

1. Make a supported Go toolchain available to the build and CI environment.
2. Add/register a maintained PostgreSQL driver, configure mandatory TLS verification and bounded pool settings.
3. Add a PostgreSQL service to CI and run migrations + repository integration tests against PostgreSQL 18.
4. Wire SQL storage into `cmd/api` with an explicit production mode; refuse startup if migration or readiness checks fail.
5. Add operational controls: graceful shutdown, DB statement/connection timeouts, secret management, backup encryption, point-in-time recovery and restore drills.
6. Only after the above is verified should PostgreSQL storage be described as production-capable.
