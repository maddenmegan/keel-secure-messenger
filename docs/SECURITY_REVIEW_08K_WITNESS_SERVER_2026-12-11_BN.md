# KEEL 08K Witness server — scoped security review (11 December 2026)

## Scope

Review covers the new `cmd/witness` executable, separate migration-owner command, inbound mTLS gate, runtime DB role verifier, startup ordering, readiness path, SQL lock/privilege semantics and the tagged PostgreSQL integration fixture. It is not an independent third-party audit and does not certify production security.

## Findings and dispositions

### 1. Standalone process boundary was missing — addressed in source

A runnable `cmd/witness` now wires SQLWitness, rotating issuer trust, Account Anchor and Global Tree Anchor HTTPS clients. It refuses to start unless both Anchor endpoints, their mTLS identities and the pinned global Anchor public key are configured. No in-memory fallback is used.

### 2. Client authentication was not enforced by the server — addressed in source

Witness listener requires TLS 1.3 and `RequireAndVerifyClientCert`, validates the client chain against a dedicated CA pool, then checks the leaf certificate SHA-256 fingerprint against an exact allowlist. TLS handshake/HTTP tests cover a good client, absent certificate and CA-valid but non-allowlisted client. This does not replace certificate lifecycle/rotation operations or network segmentation.

### 3. Runtime role needed separation from migration owner — addressed in startup policy

Startup rejects superuser/database/schema/table owner and owner-role membership, database/schema CREATE/TEMPORARY capabilities and broad table/schema mutation grants. `cmd/witness-migrate` uses `KEEL_WITNESS_MIGRATION_DATABASE_URL`; `cmd/witness` uses only `KEEL_WITNESS_DATABASE_URL`. Runtime role is limited to documented SELECT/INSERT/DELETE and column-scoped UPDATE grants.

### 4. Row locking and column-scoped grants had a subtle conflict — addressed in source, live DB still required

PostgreSQL `SELECT ... FOR UPDATE/SHARE` can require table-level UPDATE privileges. That conflicts with the intended least-privilege design. The SQL path now uses global shared/exclusive transaction advisory locks, account-scoped advisory locks and issuer/witness-scoped advisory locks as the serialization authority; row-lock clauses were removed. Writes still update only explicitly granted mutable columns. A tagged integration fixture creates the exact limited runtime role and exercises service operations. Actual PostgreSQL execution is still required to validate the permissions and lock protocol.

### 5. Readiness probe could perform a full historical audit repeatedly — addressed in source

Rotating issuer trust verifier now has a bounded cheap `Ready` path that checks the currently loaded bundle and durable high-water mark. Startup performs full append-only history verification. Witness full SQL/Merkle readiness/audit is performed on startup; the recurring `/readyz` path checks DB ping, verifier head, two Anchor health endpoints and singleton lock only.

### 6. Trust-store initialization could precede singleton lock — addressed in startup order

The session-level runtime advisory lock is acquired immediately after schema and role verification, before rotating verifier construction. This ensures only one process initializes or advances the Witness trust state.

### 7. Startup/schema checks — addressed in source

Runtime verifies exactly the known v1–v4 migration names/checksums, expected schema objects, and enabled issuer history immutability triggers. Startup fails closed when migration ledger, schema object or privilege checks fail.

### 8. PostgreSQL default PUBLIC TEMPORARY privilege — deployment contract corrected

The runtime-role verifier intentionally rejects `TEMPORARY` database privilege. PostgreSQL commonly grants `TEMPORARY` to `PUBLIC` on newly created databases; consequently, a runtime role could inherit the forbidden privilege even when no explicit grant appears in the application role setup. The earlier runbook did not call out this database-level default. The runbook now requires the dedicated Witness database owner/superuser to run `REVOKE TEMPORARY ON DATABASE keel_witness FROM PUBLIC` before startup. The tagged SQL fixture explicitly grants `TEMPORARY` to `PUBLIC` to reproduce the inherited default, asserts that the runtime role inherits it and is rejected, revokes it from `PUBLIC` and asserts acceptance, then tests a direct role grant is also rejected. This test source compiles locally but still needs live PostgreSQL execution.

## Remaining high risks / release blockers

1. **No live PostgreSQL acceptance**: runtime role grants, migration checksums, advisory lock behavior, triggers, restart and concurrency have only prepared tagged tests; not executed here.
2. **Development-only signer**: Witness signing key is a local PKCS#8 PEM file; no KMS/HSM, key ceremony, rotation service or hardware-backed attestation.
3. **Trust-state rollback**: issuer trust high-water/history in same Witness database can roll back with database restore; separate admin/storage/backup anti-rollback anchor is not implemented.
4. **Infrastructure independence**: dedicated schema/database contracts exist, but no physically independent deployment, network policy, secret manager, backup/restore or disaster-recovery exercise.
5. **Anti-abuse**: no distributed phone/identity abuse controls, central throttling, or production monitoring/alerting.
6. **Transparency split views**: no independent gossip/monitors/third-party Witness comparison. Android does not verify/persist the latest tree head or nonce receipt in rollback-resistant storage.
7. **API end-to-end**: API, Enrollment Authority and Witness have source-level wiring and in-memory HTTPS E2E tests, but not real PostgreSQL and independently run processes with production mTLS.
8. **Android and messaging protocol**: no complete Android onboarding/recovery acceptance, full 1:1 E2EE protocol or MLS interoperability proof.

## Conclusion

This change closes the missing runnable Witness source boundary and adds server-side client authentication and database least-privilege enforcement. It is not evidence of a live deployed Witness or a production secure messenger. The next gate is a real disposable PostgreSQL acceptance environment with all schema-owner/runtime-role tests, then a multi-process HTTPS+mTLS system test across API, Enrollment Authority, Witness and both Anchor services.
