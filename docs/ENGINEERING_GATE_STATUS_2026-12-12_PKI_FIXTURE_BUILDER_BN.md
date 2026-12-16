# KEEL engineering gate status — reproducible mTLS test fixtures

Date: 12 December 2026  
Scope: deterministic local test-PKI/signing-fixture generation for the five-process mTLS acceptance harness.  
Result: **fixture-builder acceptance PASS; PostgreSQL/process acceptance remains NOT RUN.**

## 1. Delivered

Added `tools/generate-mtls-test-fixtures.py`. It refuses to overwrite an existing output path and creates a mode-0700 fixture directory with:

- one test-only server CA, one API client CA and one Witness client CA;
- four server certificates with loopback IP/DNS SAN and `serverAuth` EKU;
- four positive service-client certificates and two CA-trusted but deliberately unpinned negative-test certificates, all with `clientAuth` EKU;
- separate Ed25519 PKCS#8 service signing keys for Enrollment Authority, Witness and Global Tree Anchor;
- an offline-root-signed, version-1 Enrollment Authority trust bundle, with the offline root private key kept out of the service environment;
- a generated `keel-mtls-test.env` with matching DER SHA-256 fingerprint allowlists and four distinct local `*_test` PostgreSQL URL placeholders.

Private-key files and the environment file are mode `0600`; the `private/` directory is mode `0700`. The database URL passwords are intentionally `CHANGE_ME`; the fixture generator does not create databases, roles or migrations. The initial trust bundle/key validity is limited to seven days, so generate fresh fixtures close to a test run.

Added `tools/test_mtls_fixture_generator.py` with checks for overwrite refusal, file permissions, all server/client certificate-key pairs, server SAN/EKU, client CA/EKU trust, positive/negative fingerprint allowlists, derived key identifiers, Ed25519 PKCS#8 service keys, offline-root signature validity and environment layout.

Updated `docs/MULTIPROCESS_MTLS_ACCEPTANCE_BN.md` with generation and usage instructions. Updated `.github/workflows/backend.yml` so the fixture generator and its tests run in the backend unit job, and changes to these tools/docs trigger the workflow.

## 2. Local verification

| Check | Result |
|---|---|
| `python3 -m py_compile` for fixture/preflight tools | PASS |
| `python3 tools/test_mtls_fixture_generator.py` | PASS — 7/7 |
| `python3 tools/test_mtls_gate_preflight.py` | PASS — 7/7 |
| `bash -n tools/run-mtls-process-gate.sh` | PASS |
| Backend `go test ./...` | PASS |
| Backend `go vet ./...` | PASS |
| Backend `go build ./cmd/...` | PASS |
| GitHub Actions workflow YAML parse | PASS |

The fixture tests create fresh keys in a temporary directory and remove the generated fixture set at test teardown. No test private keys or local database passwords are included in this repository source bundle.

## 3. Explicitly not proven

- No real PostgreSQL instance was available in this execution environment; `docker`, `podman`, `psql`, `postgres` and `initdb` were not installed.
- The PostgreSQL-tagged integration suite was not executed in this pass. The prior attempt to compile/run PostgreSQL-tagged tests was blocked while retrieving `github.com/lib/pq` because DNS/network access to `proxy.golang.org` failed.
- The five-process mTLS acceptance harness was not run. Certificate and signing-fixture acceptance is not equivalent to live service startup/readiness or the signed bootstrap/retry flow.
- No GitHub Actions workflow was triggered, and no commit, push or pull request was created. This source tree was provided as an archive and has no `.git` metadata.
- The existing mTLS harness deliberately unsets API database configuration and uses the API's in-memory test store. A five-process pass would still not prove API PostgreSQL durability.

## 4. Next gate

1. Add a disposable PostgreSQL setup path that provisions four distinct `*_test` databases, migration-owner roles and least-privilege runtime roles without dropping or reusing user databases.
2. Run each service migration with the owner role and verify startup as the runtime role.
3. Add a dedicated GitHub Actions job that runs the five services as separate processes using freshly generated fixtures and isolated PostgreSQL databases.
4. Extend the process gate with persistence/restart and negative identity/bootstrap cases before declaring the overall process/database gate passed.

Overall Milestone 07 / Witness engineering gate remains **IN PROGRESS**. This delivery closes only the reproducible test-fixture-generation subtask; it is not production approval or a claim that live PostgreSQL/mTLS acceptance has passed.
