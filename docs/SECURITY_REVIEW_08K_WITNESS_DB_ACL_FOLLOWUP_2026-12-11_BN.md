# KEEL — Witness database ACL follow-up (11 December 2026)

## Finding

The Witness runtime-role verifier rejects database `TEMPORARY` privilege. PostgreSQL commonly grants `TEMPORARY` to `PUBLIC` on new databases. This inherited privilege can make a newly configured non-owner runtime role fail startup even where the runbook has not explicitly granted it.

## Change

- The Witness runbook now requires the dedicated Witness database owner or superuser to execute `REVOKE TEMPORARY ON DATABASE keel_witness FROM PUBLIC`.
- The PostgreSQL integration fixture explicitly grants `TEMPORARY` to `PUBLIC` on its disposable `*_test` database to recreate the inherited default.
- It confirms the runtime role inherits `TEMPORARY` and is rejected, revokes the PUBLIC grant and expects acceptance, then tests that a direct `TEMPORARY` grant to the role is also rejected.
- CI's PostgreSQL build list now explicitly compiles the Witness runtime and migration commands with the real PostgreSQL driver build tag.

## Verification

The default Go suite, changed package race test, default vet, PostgreSQL-tagged compile-only test suite and PostgreSQL-tagged vet passed locally. The aggregate `tools/verify-local.sh` timed out during its crypto phase after the Go/race/vet/build stages; crypto self-tests were run separately and passed 60/60, as did the SHA pin audit and YAML parsing. The postgres-tagged compile-only checks used a temporary minimal `github.com/lib/pq` stub only to validate code compilation; no SQL ran. Live PostgreSQL verification is still outstanding.

## Operator note

Run the database-level `REVOKE` as the owner of the dedicated Witness database or a superuser. A schema migration-owner role that does not own the database may not have permission to change database ACLs. Keep the Witness database dedicated; do not apply this instruction to the shared API or Anchor databases.
