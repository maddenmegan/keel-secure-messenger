# Local verification — 08K Enrollment Authority & issuer trust

**Date:** 11 December 2026  
**Workspace:** `/mnt/data/keel-careful-review`

## Results

| Check | Result | Scope / caveat |
|---|---|---|
| `go test ./...` | PASS | All default Go packages, including enrollment authority and rotating issuer trust tests. |
| Sequential package race tests | PASS | Each package via `go test -race -count=1 -timeout=90s <package>`. |
| `go vet ./...` | PASS | Backend module. |
| Development API build | PASS | `cmd/api`. |
| Tree Anchor build | PASS | Development/default driver stub. |
| Tree Anchor migration build | PASS | Default driver stub; live PostgreSQL mode needs `-tags postgres`. |
| Account Anchor build | PASS | Development/default driver stub. |
| Account Anchor migration build | PASS | Default driver stub. |
| Enrollment Authority migration build | PASS | Default driver stub; live PostgreSQL mode needs `-tags postgres`. |
| Crypto self-tests | PASS | 32 Recovery/Device Envelope + 8 Root Recovery Payload + 20 Ed25519 signer checks = 60. Run standalone using `/usr/share/java/bcprov-1.80.jar`. |
| GitHub Actions SHA pin audit | PASS | 3 workflow files, all external actions pinned to full 40-character commit SHAs. |
| Workflow YAML parse | PASS | 3 workflow files. |
| PostgreSQL-tagged compile-only | PASS | Temporary modfile with empty local placeholder `github.com/lib/pq`; no SQL executed and no real driver linked. Original `go.mod` and `go.sum` hashes remained unchanged. |
| Live PostgreSQL integration | NOT RUN | No PostgreSQL server, Docker/Podman, `psql`/`postgres`, or retrievable real `lib/pq` driver in this environment. |
| Android Gradle/device tests | NOT RUN | No Android SDK/device acceptance in this verification. |
| KMS/HSM / deployed mTLS | NOT RUN | No real cloud key service or independent services were configured. |

## Important aggregate-script note

`bash tools/verify-local.sh` completed Go unit tests, every sequential Go race package, `go vet`, and all five binary builds, but the aggregate invocation timed out when entering its crypto self-test phase. The crypto checks were then run directly and all 60 passed. The GitHub Actions pin audit and YAML parsing were also run separately and passed. The aggregate timeout is not counted as a pass.

## New security-specific tests

- Root-signed bundle canonical form, derived key IDs, correct issuer/Witness scope, expiry and active-key checks.
- Sequential digest-chain transitions; old bundle, gap, fork, invalid root signature and wrong scope rejection.
- Rotation overlap, new-key acceptance, immediate emergency revocation, stale verifier refresh failure and restart rollback rejection.
- In-memory shared verification lease blocks concurrent rotation until verification completes.
- PostgreSQL-tagged shared advisory read-lease vs exclusive rotation test added; it is compile-only here and must be run against an actual disposable loopback `*_test` database.
- Enrollment Authority device P-256 proof-of-possession, 10-minute signed attestation, exact idempotent retry, conflicting request rejection, duplicate username rejection, concurrent retries and expired-reservation behavior.
- PostgreSQL-tagged Enrollment Authority tests cover migration repeatability, runtime least privilege, immutable identity update denial, delete denial and concurrent idempotent issue; not run against a live database here.

## Reproduction

```bash
cd backend
go test ./...
go vet ./...
```

Full local suite:

```bash
cd ..
bash tools/verify-local.sh
```

Standalone crypto checks (if the JAR is available):

```bash
BCPROV_JAR=/usr/share/java/bcprov-1.80.jar sh tools/crypto-selftest/run.sh
```

PostgreSQL-tagged integration tests require the actual PostgreSQL driver, a disposable loopback database ending in `_test`, and the relevant environment variables. Do not substitute the placeholder compile check for the live run.
