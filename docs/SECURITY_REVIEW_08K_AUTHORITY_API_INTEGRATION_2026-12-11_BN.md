# KEEL 08K Authority/API integration — security review

**তারিখ:** ১১ ডিসেম্বর ২০২৬  
**পরিধি:** API `/v2/accounts/bootstrap`, Authority/Witness HTTPS clients, API service wiring এবং integration tests। এটি independent penetration test বা cryptographic audit নয়।

## Review disposition

Source-level integration-এ কয়েকটি গুরুত্বপূর্ণ control যোগ হয়েছে: first-device PoP verification before issuing request; attestation-to-request exact binding; Witness-before-API-write ordering; exact-state retry check; dependency readiness; strict response parsing; and legacy bootstrap route fencing. Local unit/race tests pass (see verification report).

## Finding 1 — Witness server-side mTLS listener অনুপস্থিত

**Severity: Critical deployment blocker. Status: Open.**

`cmd/api` outbound Witness HTTP client TLS 1.3 ও client certificate পাঠায়, কিন্তু `RegistrationClient`-এর server-side trust guarantee তখনই কার্যকর হবে যখন remote Witness endpoint client certificate verify এবং allowlist enforce করবে। বর্তমানে `witnesshttp.NewHandler`-এ এই peer certificate allowlist নেই; runnable `cmd/witness` private listener-ও নেই।

**Required fix:** `cmd/witness`-এ registration/readiness-এর জন্য পৃথক private listener; TLS 1.3 `RequireAndVerifyClientCert`; dedicated Client CA; exact leaf DER SHA-256 fingerprint allowlist; public transparency reads আলাদা listener-এ। এই gap বন্ধ না হওয়া পর্যন্ত Witness registration endpoint untrusted/public network-এ expose করা যাবে না।

## Finding 2 — তিনটি durable store-এ distributed atomic transaction নেই

**Severity: High. Status: Designed/recoverable, residual operational risk.**

Authority idempotency reservation, Witness root registration/anchors এবং API account/device insert পৃথক database transaction। Witness success-এর পর API insert স্থায়ীভাবে ব্যর্থ হলে anchored root registration থেকে যায় এবং API account অনুপস্থিত থাকতে পারে। এটি সাধারণ atomic rollback নয়।

**Mitigation:** deterministic idempotency, strict binding, Witness-first order, exact existing-row reconciliation, no automatic deletion of anchored registration. Ops runbook-এ same-request retry ও manual reconciliation procedure প্রয়োজন; durable workflow/outbox status এখনও নেই।

## Finding 3 — API নিজে Issuer signature verify করে না

**Severity: Medium / trust-boundary documentation. Status: By design; final Witness dependency required.**

API Authority response-এর canonical structure, digest ও exact submitted identity binding যাচাই করে, কিন্তু API নিজস্ব offline-root-signed issuer trust bundle দিয়ে cryptographic issuer signature যাচাই করে না। Cryptographic signature, issuer key ID, revocation, issuer/Witness scope ও expiry verification-এর দায়িত্ব Witness-এর `RotatingAttestationVerifier`। তাই API কখনো Witness registration success ছাড়াই local account তৈরি করতে পারে না—এই ordering অপরিহার্য। Witness must run the actual rotating verifier, not the test-only static policy.

## Finding 4 — Test E2E-এর scope সীমিত

**Severity: Medium. Status: Documented limitation.**

Integration test actual HTTP handlers ও TLS `httptest` servers ব্যবহার করে, কিন্তু Authority/Witness stores in-memory এবং Witness verifier test policy। এটি API orchestration, binding, idempotent retry ও failure ordering যাচাই করে; independent processes, SQLWitness, SQLIssuerTrustStateStore, Account Anchor, Global Anchor, live PostgreSQL বা remote KMS/HSM যাচাই করে না।

## Finding 5 — Readiness is not full security attestation

**Severity: Medium. Status: Documented.**

API readiness check Authority/Witness readiness contracts এবং API SQL ping যাচাই করে। Readiness pass মানেই separate failure domains, anchor integrity, key custody, external backup rollback protection, Android verification, user auth বা E2EE ready—এমন নয়।

## Finding 6 — mTLS certificate lifecycle ও service identity operations

**Severity: High before production. Status: Partially implemented.**

Enrollment Authority server TLS 1.3 + client CA + exact leaf fingerprint allowlist enforce করে; API আলাদা CA/client certificate ব্যবহার করে। তবে certificate issuance, SPIFFE-like service identity, revocation/rotation automation, audit, overlap rollback and emergency disablement operationalized নয়। Fingerprint allowlist-এ expired/revoked certificate ভুলক্রমে রেখে দিলে CA verification ছাড়াও access অনুমতি পাবে না—তবুও rotation governance প্রয়োজন।

## Finding 7 — Abuse / public identity enumeration

**Severity: High before production. Status: Partially mitigated.**

Enrollment Authority ও API have bounded request/rate controls. But source uses per-process/in-memory rate limiting; distributed abuse detection, phone proof, bot defenses, fraud signals, device attestation and operations are missing. Error shapes reduce username enumeration but do not replace global anti-abuse.

## Release blockers

1. Runnable Witness with server-side private mTLS registration listener and no public write path.
2. `SQLWitness` wired to separate DB + rotating issuer verifier + per-account and global anchors; schema/runtime role and single-instance lock verified.
3. Live PostgreSQL and independent-process fault/restart/concurrency acceptance.
4. Explicit reconciliation for Authority/Witness/API partial commits and service recovery operations.
5. KMS/HSM, offline root ceremony, independent backup anti-rollback anchor and monitoring/gossip.
6. Android attestation validation and durable anti-rollback state.
7. Independent security review before any real-user deployment.

**Conclusion:** this update improves the source trust-flow ordering and local test coverage. KEEL remains a development prototype, not a production identity authority or E2EE messenger.
