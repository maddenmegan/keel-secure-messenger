# KEEL Engineering Gate — PGPASSFILE Credential Hardening (15 December 2026)

## Scope

This is a security-focused follow-up to the Milestone 07 PostgreSQL/mTLS test infrastructure. It is not a PostgreSQL acceptance result and does not change the milestone exit criteria.

## Reason for the change

PostgreSQL documents that `PGPASSWORD` is not recommended for security reasons because some operating systems allow other local users to inspect process environments. Its password-file mechanism (`PGPASSFILE`) uses `hostname:port:database:username:password` lines; Unix permissions must exclude group/world access, and `:` and `\\` in fields must be escaped. The first four fields support `*` wildcard matching, so this provisioner rejects wildcard characters in the exact-match identity fields.

## Implemented behavior

- Admin connection URIs remain loopback-only and must not contain a password.
- Local interactive runs collect the admin password directly from `/dev/tty` using a no-echo read. A user does not need to export the password into the shell environment.
- Non-interactive CI may supply `PGPASSWORD` as an input. The provisioner captures and unsets it before starting any child process. This is a CI compatibility path, not the recommended local path.
- The secret is piped directly to the Python passfile writer over standard input. It is not placed in process arguments, child environment variables, or an intermediate plaintext file.
- The generated `PGPASSFILE` is mode `0600`, stored inside a mode `0700` temporary directory, contains the admin and four exact runtime credential entries, and is removed by the EXIT cleanup trap. `psql` receives only `PGPASSFILE` and runs with `--no-password`.
- Password/file fields escape colon and backslash. Control characters and wildcard matching in the first four fields are rejected.
- The generated runtime overlay remains mode `0600` and contains only the four service runtime URLs, not migration-owner credentials.
- The fixture README and Bangla acceptance runbook now describe the no-echo local prompt and CI-only environment input.

## Regression coverage

`tools/test_mtls_db_provisioner.py` now exercises both non-interactive and pseudo-terminal paths. It checks that the password is not echoed, rejects a URI containing a password, rejects wildcard database identifiers and control-character passwords, fails closed without a credential in a non-interactive run, ensures all child test processes receive no `PGPASSWORD`, checks the `PGPASSFILE` mode (`0600`) and parent directory mode (`0700`), verifies escaped `:` and `\\`, checks the four runtime credential entries, and ensures no intermediate plaintext password file is created.

## Local validation reproduced

- PKI fixture generator tests: 8/8 PASS.
- PostgreSQL provisioner contract tests, including PTY no-echo test: PASS.
- mTLS certificate preflight tests: 7/7 PASS.
- All shell scripts: `bash -n` PASS.
- Backend: `go test ./...`, `go vet ./...`, `go build ./cmd/...`, and `gofmt` check PASS (cached Go dependencies; `GOPROXY=off`, `GOSUMDB=off`).
- Targeted Go race tests: PASS for `internal/bootstrapprotocol`, `cmd/mtls-bootstrap-probe`, `internal/httpapi`, `internal/recoverywitness`, `internal/accountanchor`, and `internal/treeanchor`.
- Crypto self-tests: 32 envelope checks + 8 recovery payload checks + 20 root signer checks = 60 PASS.
- GitHub Actions YAML: all three workflow files parsed successfully. Action dependency pin audit: PASS; all `uses:` references are pinned to full 40-character commit SHAs.
- Secret/artifact scan: no `.env`, private-key file, certificate bundle, database, or SQLite artifact found in the source tree.

The full-repository Go race suite did not finish within the execution window; only the six targeted packages above are verified with `-race`. This is not reported as a full-race pass.

## Acceptance blockers and GitHub state

- No `psql`, `postgres`, `initdb`, Docker, or Podman executable is available in this environment. A live PostgreSQL-tagged migration/ACL test could not be run. The earlier attempt to resolve `github.com/lib/pq v1.12.3` was also blocked by DNS/network access.
- The five-process mTLS gate has not been executed against real service processes and separate PostgreSQL databases. The API-side harness still uses its in-memory test store; this does not prove API PostgreSQL persistence.
- The GitHub repository `maddenmegan/keel-secure-messenger` remains at initial commit `a7f99e1d494c8eea645ee914d6abb7f5db9a5576`; `main` contains only `README.md`. The connected integration allowed reads, but both create-issue and create-branch operations returned HTTP 403 (`Resource not accessible by integration`). No source import, commit, push, branch, PR or Actions run occurred.

## Gate decision

**Milestone 07: IN PROGRESS / NOT PASSED.** This pass improves credential handling and regression evidence. It does not prove real PostgreSQL migrations, database ACL integration, five-process mTLS acceptance, durable API storage, or production readiness.
