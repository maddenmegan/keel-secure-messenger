# KEEL 08K Authority/API integration — local verification

**তারিখ:** ১১ ডিসেম্বর ২০২৬

## Verified in this source tree

The complete `bash tools/verify-local.sh` command finished with exit code 0 on the final updated source snapshot. Its output confirms:

- Go formatting check: clean.
- `go test ./...`: all backend packages passed.
- Sequential `go test -race -count=1 -timeout=90s` for every package: passed.
- `go vet ./...`: passed.
- Development API, Enrollment Authority, keygen, migrations, Account Anchor and Global Anchor binaries: built successfully.
- Cryptographic self-tests: 32 envelope checks + 8 recovery payload checks + 20 Bouncy Castle signer checks = 60 passed.
- GitHub Actions full-commit-SHA audit: all references pinned in 3 workflow files.
- Workflow YAML parsing: `.github/workflows/android.yml`, `backend.yml` and `crypto-envelope.yml` all parse successfully.

Focused test coverage included:

- API v2 bootstrap E2E test: first request creates account (`201`), exact retry returns the same identity/event mapping (`200 already_created`), and Witness outage does not create an API account (`503`).
- Legacy operator-token bootstrap returns `410` while Authority/Witness mode is enabled.
- API readiness fails when a configured dependency fails readiness.
- Enrollment Authority TLS 1.3 server handshake: allowlisted client certificate accepted; no client certificate rejected; CA-valid but non-allowlisted certificate rejected.
- Strict HTTP parsing tests: duplicate JSON keys (including escaped/nested names), unknown fields, multiple JSON values, redirects and malformed upstream responses rejected.

## Verification boundaries

- API E2E uses in-process HTTPS test servers and in-memory Authority/Witness/API stores. Witness test verifier is a static test policy, not the production `RotatingAttestationVerifier` backed by the SQL trust high-water store.
- Witness server-side mTLS/fingerprint enforcement is not implemented in a runnable `cmd/witness`; API's mTLS client identity is loaded but no real Witness server handshake was run.
- Live PostgreSQL not available in the execution environment. No real schema migration, role/privilege, SQL CAS, advisory-lock, trigger, restore/restart or multi-process DB integration is claimed by this report.
- Android Gradle build, emulator/device integration, AndroidKeyStore, app attestation and UI flow were not tested in this backend change.
- KMS/HSM, independent network/deployment, backup rollback anchor, monitoring/gossip and external security audit were not tested.

## How to repeat

```bash
bash tools/verify-local.sh
```

The final snapshot completed the aggregate script successfully. This records local source checks only, not live database or production acceptance.
