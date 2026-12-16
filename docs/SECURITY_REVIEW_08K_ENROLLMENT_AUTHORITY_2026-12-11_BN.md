# KEEL — Scope-limited security review: Enrollment Authority & issuer trust

**Date:** 11 December 2026  
**Scope:** local source review of `internal/enrollmentauthority`, `internal/recoverywitness/issuer_trust*`, Witness schema v4, and tagged PostgreSQL fixtures.  
**Not an independent audit and not a production certification.**

## Addressed in source

### 1. Static issuer-key pin could not support rotation

**Finding:** A single issuer public key in `AttestationPolicy` cannot support planned rotation, overlap, or emergency revocation.

**Disposition:** Added offline-root-signed, versioned, digest-linked trust bundles and `RotatingAttestationVerifier`. The legacy static policy is explicitly documented as compatibility-only. Rotation requires the exact next version and previous digest.

### 2. Emergency key revocation semantics were undefined

**Finding:** A key could remain accepted for previously issued attestations after compromise.

**Disposition:** A nonzero revocation timestamp in the current root-signed trust bundle causes all attestations signed by that key to be rejected immediately. Normal retirement uses key validity windows and supports overlap.

### 3. Persisted high-water check alone left a mid-request rotation race

**Finding:** A second Witness process could commit emergency revocation after a request's initial database head check but before signature verification completed.

**Disposition:** `SQLIssuerTrustStateStore.WithCurrentHead` holds a shared PostgreSQL transaction advisory lock for the complete verification callback; rotation/CAS uses the matching exclusive lock. Local verifier read locks also prevent same-process rotation during verification. A PostgreSQL-tagged concurrency integration test was added. The live test has not run in this environment.

### 4. Database restart could silently accept a previous trust bundle

**Finding:** Process memory alone cannot provide restart-safe rollback rejection.

**Disposition:** Witness schema v4 persists the current trust head and append-only history. Startup checks the complete history in bounded keyset batches and requires the configured bundle to equal or advance the exact current head.

### 5. Enrollment retry could generate multiple accounts or attestations

**Finding:** Network retry after server-side success must not create a new identity or a different signed statement.

**Disposition:** SQL reservation uses a hashed idempotency key, unique username/account/event values, request fingerprint, and one-time stored attestation. Exact retries return the already committed attestation; conflicting payload is rejected; expired reservation cannot silently reissue.

### 6. Runtime database user could rewrite enrollment identity

**Finding:** Table-wide UPDATE would let a compromised service credential alter account identity fields.

**Disposition:** Runtime role contract restricts INSERT to identity reservation fields and UPDATE to `attestation_json`/`issued_at`. SQL integration tests attempt immutable-field update and DELETE using runtime credentials.

## Residual risks and blockers

1. **Offline root custody:** Trust bundles rely on an offline Ed25519 root private key. Root-key generation, multi-person approval, secure signing workstation, rotation/recovery ceremony and public-key transition are not implemented. Witness only pins the configured root public key.
2. **Database-backup rollback:** Trust history and high-water are inside the Witness database. A full database+backup rollback can roll them back together. A separately administered external trust anchor/monitor is still required.
3. **Issuer signing custody:** `Ed25519Signer` stores a private key in process memory and is explicitly development/test only. No KMS/HSM adapter exists.
4. **No runnable public Authority server:** The code currently provides core `Service`, `Store`, SQL implementation and migration command, but no HTTP server or production service deployment command.
5. **No end-to-end Witness/API wiring:** `RotatingAttestationVerifier` implements the Witness verifier interface, but `cmd/witness` and bootstrap API dependency wiring are not present. The primary API does not yet consume an independently deployed Enrollment Authority response.
6. **No production anti-abuse layer:** Registration rate limits, bot resistance, phone verification, operational alerting and abuse response are not integrated.
7. **No live database validation:** Actual PostgreSQL server/driver were unavailable in the current execution environment. PostgreSQL-tagged code only received compile-only verification with a temporary placeholder package; SQL behavior remains unproven until live CI/local acceptance.
8. **No KMS/HSM, cloud isolation or external audit:** Separate databases are source/configuration contracts, not deployed independent failure domains.

## Security conclusion

The source now has a defined enrollment-signing boundary, issuer key rotation/revocation protocol, durable Witness-side high-water history and shared/exclusive verification lease. These are meaningful engineering foundations, but they are not live infrastructure and have not been through an independent cryptographic/security audit. Do not deploy this source as a production identity authority or advertise KEEL as production secure.
