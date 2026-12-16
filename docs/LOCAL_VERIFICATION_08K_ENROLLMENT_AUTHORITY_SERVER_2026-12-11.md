# Local verification — Enrollment Authority HTTPS server

**তারিখ:** ১১ ডিসেম্বর ২০২৬  
**Source tree:** `/mnt/data/keel-careful-review`

## Passed

- `go test ./...` — সব backend package passed.
- Sequential race detector — সব ১৫টি Go package passed.
- `go vet ./...` — passed.
- Eight default binaries built individually: API, Global Anchor, Global Anchor migration, Account Anchor, Account Anchor migration, Enrollment Authority migration, Enrollment Authority HTTPS server, Enrollment Authority keygen.
- Focused Enrollment Authority tests passed: core idempotent enrollment, strict HTTP request parsing, nested/escaped duplicate JSON rejection, TLS-only enrollment, generic username conflict, body-size limit, rate limiting, `X-Forwarded-For` spoof rejection, failed readiness/operational gate and key-file handling.
- `tools/crypto-selftest/run.sh` — 32 Recovery/Device Envelope, 8 Root Recovery Payload, 20 Bouncy Castle signer checks; 60 total passed.
- `tools/check-actions-pinned.sh` — all GitHub Actions references in 3 workflows pinned to full commit SHAs.
- PyYAML parse — all 3 GitHub workflow files passed.
- PostgreSQL-tagged source and test compile-only check — passed with a temporary empty local placeholder module for `github.com/lib/pq`. The temporary modfile was used; repository `backend/go.mod` and `backend/go.sum` hashes remained unchanged.
- Go formatting check — passed.

## Aggregate script behavior

`bash tools/verify-local.sh` was started twice. The latest execution completed Go unit tests, every package race test and `go vet`, then exceeded the 240-second command time limit during the default API build. The first attempt also stopped at the API build stage. All eight binary builds were then run individually in a separate command and passed. Crypto tests, pin audit and YAML parsing were run separately and passed. Therefore the aggregate script itself is **not reported as a complete successful run**.

## Not verified

- Real `github.com/lib/pq` driver build: download failed because DNS resolution for `proxy.golang.org` was refused.
- No PostgreSQL server/client or container runtime is available (`postgres`, `pg_ctl`, `psql`, `docker`, `podman` absent).
- PostgreSQL migration, schema checksum, runtime privilege enforcement, advisory singleton lock exclusivity, DB connection loss, restart and concurrent idempotency SQL tests were not executed.
- HTTPS process was not launched against a real database/certificate bundle; HTTP handler behavior was tested with Go `httptest.NewTLSServer`.
- Server intentionally rejects production mode. No KMS/HSM, distributed rate limiter, phone/anti-bot, production TLS termination topology or independent infrastructure was tested.
- `cmd/api` still uses its legacy registration-token bootstrap route; it does not call this Enrollment Authority. Witness rotating verifier, Account Anchor and Android registration are not wired end-to-end.

## Interpretation

The source compiles, unit/race tests pass, and development binaries build. These results validate local code behavior only. They do not constitute live PostgreSQL, production deployment, cryptographic audit, identity-authority approval or secure-messenger release evidence.
