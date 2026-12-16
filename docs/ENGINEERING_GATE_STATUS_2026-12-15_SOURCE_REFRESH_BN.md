# KEEL Engineering Gate Status — 15 December 2026

## This pass

- Hardened the PostgreSQL test provisioner so the admin database URI never carries a password. Interactive local runs now prompt inside the provisioner, avoiding a password environment variable. For non-interactive CI, `PGPASSWORD` remains an input only: the current follow-up immediately unsets it and writes a private mode-0600 `PGPASSFILE`; child processes never receive the environment variable. Role passwords are streamed to `psql` stdin.
- Reduced repeated Python subprocesses in database URL generation. The validated loopback URI is parsed once; generated role names and passwords use a restricted URL-safe alphabet.
- Added provisioner contract coverage for the default `sslmode=disable` behavior when the admin URI omits an SSL mode and for preservation of an explicitly supplied `sslmode=verify-full`.
- Simplified local and GitHub Actions race-test invocation to one package-serial Go command (`go test -p 1 -race ... ./...`) rather than a shell process-substitution loop.
- Added Python cache/bytecode exclusions to `.gitignore`; removed the accidentally archived `__pycache__` artifact.

## Validation completed locally

- PKI fixture generator: 8/8 tests passed.
- PostgreSQL provisioner contract: passed. The follow-up now prompts from `/dev/tty` for local interactive use, accepts `PGPASSWORD` only for non-interactive CI, unsets that variable before child processes, pipes the value directly into a writer (no intermediate plaintext file), and uses a private mode-0600 `PGPASSFILE` under a mode-0700 directory. Regression checks cover no-echo prompt behavior, `:` and `\` escaping, exact-match runtime entries, wildcard/control-character rejection, URI password rejection, child-environment isolation and cleanup behavior.
- mTLS certificate preflight: 7/7 tests passed.
- Go unit tests: `GOPROXY=off GOSUMDB=off go test ./...` passed using the already cached module dependencies.
- Go vet: `GOPROXY=off GOSUMDB=off go vet ./...` passed.
- Go command builds: `GOPROXY=off GOSUMDB=off go build ./cmd/...` passed.
- The full-repository race command did not finish within this follow-up execution window. The six selected security-critical packages passed under `-race`; the complete repository race suite is therefore **not freshly verified** and remains a CI task.
- Java crypto self-tests: 32 + 8 + 20 = 60 checks passed.
- All shell scripts passed `bash -n`; Go formatting check passed; all three workflow YAML files parsed; all Actions `uses:` entries remained pinned to full 40-character SHAs.

The aggregate `tools/verify-local.sh` wrapper also did not complete in this execution environment. The full-repository race suite remains unverified here; this report records only the component checks that completed independently.

## PostgreSQL and process acceptance remain blocked

- The PostgreSQL-tagged compile probe could not fetch `github.com/lib/pq v1.12.3`; the module is not cached and this runtime cannot reach the Go module proxy.
- Docker, Podman, `psql`, `postgres`, and `initdb` are unavailable in this runtime.
- No live PostgreSQL migration, database ACL integration, or five-process mTLS acceptance was executed.

## GitHub state

The repository `maddenmegan/keel-secure-messenger` default branch was inspected. `main` still contains only the initial 23-byte `README.md`, at commit `a7f99e1d494c8eea645ee914d6abb7f5db9a5576`. Attempts to create a tracking issue and a new branch both returned HTTP 403 (`Resource not accessible by integration`). No KEEL source was pushed, no branch or pull request was created, and no GitHub Actions workflow was run.

The source snapshot is packaged separately. Do not infer that it is already present in GitHub.

## Gate decision

**Milestone 07 remains IN PROGRESS / NOT PASSED.** The local harness and supporting source have improved, but real PostgreSQL and five-process mTLS acceptance remain required. Production readiness is not claimed.
