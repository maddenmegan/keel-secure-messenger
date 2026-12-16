# PostgreSQL repository milestone

## Status

The backend now contains a PostgreSQL-oriented `database/sql` repository implementing the existing `store.Store` contract and an embedded, checksum-verified migration runner. This is source implementation plus scripted-driver tests; it is **not yet wired into `cmd/api`**, no PostgreSQL driver is bundled, and no real PostgreSQL server integration test has run in this environment. The development API continues to use memory or the local JSON snapshot store.

Do not describe this milestone as production PostgreSQL deployment.

## Repository implementation

`internal/store/postgres.go` implements:

- account + first-device creation in one transaction;
- trusted-device enrollment and enumeration;
- identity public-key and device-key reads;
- authentication challenge creation, lookup and atomic one-time consumption;
- hashed bearer-session persistence and active-device checks on session lookup;
- device revocation, with revoked devices immediately excluded from session lookup;
- sender/recipient active-device checks and transactional ciphertext mailbox insertion;
- recipient/device-scoped inbox reads and acknowledgements;
- transactional expiry cleanup for old mailbox envelopes, expired sessions and authentication challenges.

The SQL layer uses PostgreSQL `$n` placeholders and PostgreSQL SQLSTATE mapping, but it depends only on `database/sql`. Deployment must provide a maintained PostgreSQL driver and register it before creating the repository. Driver-specific code and connection setup deliberately remain outside this package.

## Migration runner

`migrations/migrate.go` embeds every root-level `NNN_name.sql` file. It:

1. validates and sorts migration filenames;
2. opens one transaction and takes a PostgreSQL transaction-scoped advisory lock;
3. creates `keel_schema_migrations` if absent;
4. applies unapplied migrations in order;
5. records SHA-256 checksums and filenames;
6. refuses to run if an already-applied migration was edited.

Applied migrations are immutable. Any schema change must be a new numbered migration. Each migration is split into statements by a small lexer that respects SQL strings, quoted identifiers, line comments, nested block comments and dollar-quoted bodies. It rejects unterminated constructs rather than guessing.

## Current limits and next gates

- No PostgreSQL driver is included or registered in the API process.
- `cmd/api` does not yet have a `KEEL_DATABASE_URL` production mode.
- No live PostgreSQL integration test has run; unit tests use a scripted `database/sql/driver` and do not emulate PostgreSQL semantics.
- The local toolchain in this environment is Go 1.23.2. The official `jackc/pgx` repository currently states Go 1.25+ and its releases page currently lists v5.11.0 as latest. A toolchain download was attempted but network DNS access is blocked here. Do not pin an old driver solely to make this constrained runner compile.
- Production connection setup still needs TLS verification, bounded pool sizes, connection and statement timeouts, credential/secret management, graceful shutdown, migration-before-serving policy and a real Postgres CI service.
- The current file store remains development-only, unencrypted at rest, single-process and unsuitable for real user data.

Recommended database baseline for deployment: PostgreSQL 18 on its current minor release (18.7 as of 2026-12-09). PostgreSQL 14 reached end-of-life on 12 November 2026 and must not be selected for a new production deployment. See the [PostgreSQL versioning policy](https://www.postgresql.org/support/versioning/) and the [12 November 2026 security release notice](https://www.postgresql.org/about/news/postgresql-187-1712-1616-1520-1425-and-19-rc-2-released-3442/).

## Verification performed in this milestone

- `go test ./...`
- `go test -race ./...`
- `go vet ./...`
- SQL migration lexer tests against all embedded migration files
- scripted-driver tests for transactional account creation, rollback on unique violation, single-use challenges, session not-found handling, recipient-scoped acknowledgements, and repository query paths

These checks validate local Go behavior and query/transaction contracts. They do not substitute for running the migrations and repository tests against supported PostgreSQL versions.
