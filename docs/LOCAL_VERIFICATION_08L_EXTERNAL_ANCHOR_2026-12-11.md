# 08L External Global Anchor — Local Verification Record

**Date:** 2026-12-11  
**Workspace:** local source tree only; no code was pushed to GitHub.

## Passed checks

| Check | Result |
|---|---|
| `go test ./...` | Passed for all backend packages. |
| Sequential Go race detector | Passed for every package returned by `go list ./...`, including `treeanchor`, `cmd/tree-anchor`, and `cmd/tree-anchor-migrate`. |
| `go vet ./...` | Passed. |
| Default development API build | Passed. |
| Default `cmd/tree-anchor` build | Passed (without PostgreSQL build tag, its explicit driver stub is linked). |
| Default `cmd/tree-anchor-migrate` build | Passed (without PostgreSQL build tag, its explicit driver stub is linked). |
| Cryptographic Java self-tests | Passed separately: 32 Recovery/Device Envelope + 8 Root Recovery Payload + 20 Bouncy Castle Ed25519 signer = 60 checks. Command used `BCPROV_JAR=/usr/share/java/bcprov-1.80.jar sh -x tools/crypto-selftest/run.sh`. |
| GitHub Actions full-SHA pin audit | Passed; 3 workflow files checked. |
| Workflow YAML parse | Passed; 3 files parsed. |
| `gofmt` and shell syntax | Passed; no unformatted Go files and shell scripts passed `bash -n`. |
| Focused Anchor service/HTTP/CLI tests | Passed as part of the full Go suite and race run. |

## Aggregate script outcome

`bash tools/verify-local.sh` completed all Go unit tests, all sequential race tests, `go vet`, API build, and both Anchor binary builds. The overall command then exceeded the container's 240-second execution limit after entering the cryptographic self-test stage. The cryptographic self-tests and SHA pin audit were therefore run independently and both passed. The aggregate command's timeout is **not** recorded as a full-script pass.

## Important environment limits

- No live PostgreSQL server or container runtime was available in this environment. Actual Anchor schema migration, role privilege queries, trigger presence/enforcement, serializable CAS transactions, session advisory lock and lock-loss monitoring, process restart, concurrent service fencing, and backup/restore behavior have **not** been run against PostgreSQL.
- `go test -modfile=<temporary modfile> -tags postgres -run '^$' ./...` compiled all packages using a temporary empty local placeholder module for `github.com/lib/pq`. This is compile-only: the placeholder does not register a PostgreSQL driver and did not run tests or prove connectivity. The project `go.mod`/`go.sum` were not modified by that compile-only check. Live use of the actual `github.com/lib/pq` driver remains unverified.
- `cmd/api` is not yet configured to construct `treeanchor.HTTPClient` and inject it into `SQLWitness`; the new service is not yet used by the live API bootstrap.
- Android Gradle/JUnit/physical-device Keystore verification, KMS/HSM, external anchor deployment, client certificate lifecycle, independent backup restore, monitor/gossip and external review are not covered.

A complete local code/test pass is necessary but not sufficient for production readiness.
