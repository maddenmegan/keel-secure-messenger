# KEEL Engineering Gate — Admin Credential Argument Hardening (2026-12-15)

## Scope

PostgreSQL mTLS test-database provisioner-এর credential exposure review এবং hardening। এটি Milestone 07-এর supporting test-infrastructure change; Milestone 07 acceptance result নয়।

## Finding

Provisioner আগে admin connection URL positional CLI argument হিসেবে নিত। Script URL parse করে password সরিয়ে `PGPASSWORD`-এ দিলেও প্রথম process invocation-এর argv-তে password প্রকাশিত হতে পারত। “Password process arguments-এ নেই” মন্তব্যটি তাই পুরোপুরি সত্য ছিল না।

## Change

- Admin connection URL এখন credential-free হতে হবে; embedded password থাকলে script early reject করে।
- In this historical pass, admin authentication was moved out of the URL into `PGPASSWORD`. **Superseded by the follow-up `PGPASSFILE` hardening:** the latest provisioner captures and unsets `PGPASSWORD`, pipes the value directly to a password-file writer, then gives child `psql` only a private mode-0600 `PGPASSFILE`.
- GitHub Actions job ও PKI-generated README এবং বাংলা acceptance runbook নতুন contract ব্যবহার করে।
- Generated README-তে password interactive hidden prompt থেকে নেওয়া হয়; password-bearing URI example সরানো হয়েছে।
- Provisioner mock test `psql` argument log পরীক্ষা করে এবং embedded-password URI rejection নিশ্চিত করে।
- Fixture-generator regression test README-র password-free URI এবং PostgreSQL superuser requirement যাচাই করে।

## Validation

- `bash -n` for provisioner, process harness and local verifier: PASS
- `python3 tools/test_mtls_db_provisioner.py`: PASS
- `python3 tools/test_mtls_fixture_generator.py`: PASS, 8/8
- `python3 tools/test_mtls_gate_preflight.py`: PASS, 7/7
- `bash tools/check-actions-pinned.sh`: PASS; all references in 3 workflow files use full commit SHAs
- GitHub Actions workflow YAML parse: PASS
- `go test ./...`: PASS
- `go vet ./...`: PASS
- `go build ./cmd/...`: PASS
- Targeted race tests: PASS for `internal/bootstrapprotocol`, `cmd/mtls-bootstrap-probe`, `internal/recoverywitness`, `internal/accountanchor`, `internal/treeanchor`, and `internal/httpapi`
- Aggregate `tools/verify-local.sh` did not complete within the execution window; its component checks were run separately and the checks above passed.
- PostgreSQL-tagged compile was attempted but blocked while downloading `github.com/lib/pq v1.12.3`: DNS lookup for `proxy.golang.org` failed (`connection refused`). No `psql`, `postgres`, `initdb`, Docker or Podman executable is available in this environment.

## GitHub repository status

The connected repository `maddenmegan/keel-secure-messenger` was checked. Its `main` branch still contains only `README.md` (repository size reported as 0 KB); the 263-file KEEL source tree in this bundle has not been committed or pushed. No branch or pull request was created in this pass.

## Gate decision

**Milestone 07: IN PROGRESS / NOT PASSED.** This change removes an admin-credential-in-argv exposure path and aligns the test runbooks. It does not prove real PostgreSQL migrations, runtime ACL behavior under PostgreSQL, five-process TLS acceptance, API persistence, or production readiness.
