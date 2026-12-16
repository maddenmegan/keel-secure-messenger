# KEEL 08K — Runnable Witness service boundary (11 December 2026)

## এই ধাপের লক্ষ্য

আগের source-এ `SQLWitness`, issuer trust verifier, per-account Account Anchor এবং global Transparency Tree Anchor client থাকলেও একটি runnable `cmd/witness` process ছিল না। এই ধাপে Witness-এর নিজস্ব process boundary তৈরি হয়েছে, যাতে API-এর v2 bootstrap request আর সরাসরি in-memory test handler-এর ওপর নির্ভর না করে একটি আলাদা SQL-backed Witness service-এ পাঠানো যায়।

এটি development-only service implementation; production deployment নয়। `KEEL_ENV` development ছাড়া অন্য কিছু হলে service start-ই প্রত্যাখ্যান করে।

## যা যুক্ত হয়েছে

### 1. আলাদা process ও migration command

- `backend/cmd/witness`: SQL-backed Witness HTTPS process.
- `backend/cmd/witness-migrate`: schema-owner role দিয়ে আলাদা migration command.
- `-tags postgres` ছাড়া এই দুটি binary live SQL service/migration চালাতে পারে না.
- Runtime process নিজে migration চালায় না; startup-এ migration ledger ও trigger verify করে.

### 2. Witness database binding ও startup gate

Runtime startup-এ:

1. dedicated Witness DB-তে সংযোগ ও ping.
2. v1–v4 migration names/checksums exact match.
3. প্রয়োজনীয় tables, sequence, trigger function এবং issuer-history append-only triggers enabled কি না পরীক্ষা.
4. current DB role superuser, schema/table owner বা owner-role member কি না পরীক্ষা.
5. broad table-level mutation grant নেই, কিন্তু নির্দিষ্ট required column/table grants আছে কি না পরীক্ষা.
6. dedicated session-level advisory singleton lock নেয়.
7. তারপর issuer trust verifier initialize করে, যাতে lock নেওয়ার আগে trust high-water mark mutate না হয়.
8. rotating issuer verifier, SQLWitness এবং দুই external Anchor client readiness পরীক্ষা.

একটি pinned database connection singleton lock ধরে রাখে। তাই `KEEL_WITNESS_DB_MAX_OPEN_CONNS` কমপক্ষে 2 হতে হবে। প্রতি পাঁচ সেকেন্ডে lock ownership পরীক্ষা হয়; lock হারালে process বন্ধ হয়।

### 3. Inbound mTLS enforcement

Witness listener:

- TLS 1.3 minimum.
- `tls.RequireAndVerifyClientCert`.
- dedicated client CA bundle.
- verified leaf certificate-এর SHA-256 fingerprint exact allowlist.
- certificate নেই / CA verification ব্যর্থ হলে TLS handshake ব্যর্থ; CA-valid কিন্তু allowlist-বহির্ভূত client HTTP 401 পায়.

API process-এর outbound client certificate fingerprint অবশ্যই Witness server-এর `KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256`-এ অন্তর্ভুক্ত করতে হবে। Certificate rotation-এর সময় allowlist-এ overlap window রাখতে হবে এবং পুরোনো certificate প্রত্যাহারের আগে API process restart/connection recycling করতে হবে।

### 4. Outbound Anchor connections

Witness কোনো memory fallback ব্যবহার করে না। দুইটি আলাদা HTTPS+mTLS client আবশ্যক:

- Account Anchor: `recoverywitness.MonotonicAnchor`.
- Global Tree Anchor: `recoverywitness.TransparencyTreeAnchor`.

Global Anchor Ed25519 public key আলাদাভাবে pin করা হয়। HTTPS server certificate validation ও client certificate আলাদা প্রতিটি Anchor-এর CA/certificate/key দিয়ে configure করতে হয়।

### 5. Issuer trust

- Offline root public key environment থেকে pin করা হয়; private root Witness process-এ থাকে না.
- Root-signed issuer trust bundle regular non-symlink file থেকে লোড হয়.
- Duplicate JSON keys (case-insensitive match-সহ), unknown fields এবং trailing JSON value reject হয়.
- Durable issuer high-water mark ও append-only trust history Witness DB-তে থাকে.
- Startup-এ পুরো history chain audit; readiness probe-এ cheap high-water check.

### 6. Advisory-lock serialization ও least privilege

PostgreSQL row-lock query (`SELECT ... FOR UPDATE/SHARE`) সরানো হয়েছে যেখানে তার জন্য অনাকাঙ্ক্ষিত table-wide UPDATE প্রয়োজন হতে পারত। এখন:

- global Merkle append/read coordination: exclusive/shared transaction advisory lock.
- per-account mutation: account-scoped transaction advisory lock.
- issuer rotation/verification: issuer+witness scoped exclusive/shared advisory lease.
- Witness process singleton: dedicated session-level advisory lock.

এই protocol-এর কারণে runtime role-কে কেবল নির্দিষ্ট mutable columns update করার অনুমতি দেওয়া যায়। PostgreSQL integration test-এ এই grants দিয়ে SQLWitness readiness, account registration/envelope update, issuer trust transition, append-only denial এবং singleton-lock behavior পরীক্ষা করার code রয়েছে। তবে বর্তমান execution environment-এ live PostgreSQL ছিল না; এই integration test এখনো বাস্তব DB-তে চালানো হয়নি।

**Database ACL সতর্কতা:** PostgreSQL নতুন database-এ `PUBLIC`-কে সাধারণত `TEMPORARY` privilege দেয়। Witness verifier runtime role-এর এই privilege নিষিদ্ধ করে। তাই Witness database-এর owner/superuser-কে `REVOKE TEMPORARY ON DATABASE keel_witness FROM PUBLIC` চালাতে হবে। Runbook ও tagged SQL fixture-এ এই default ACL এবং ভুল করে runtime role-কে `TEMPORARY` দেওয়ার negative case যুক্ত হয়েছে।

## Endpoints

Witness-এর বিদ্যমান v1 API contract অপরিবর্তিত:

- `GET /healthz` — liveness.
- `GET /readyz` — bounded dependency readiness.
- `POST /v1/registrations` — signed Enrollment Authority attestation যাচাই করে immutable account-root binding register.
- `POST /v1/envelopes` — Root-signed recovery envelope head append.
- `POST /v1/checkpoints` — signed checkpoint.
- `GET /v1/tree-head`, `/v1/proofs/inclusion`, `/v1/proofs/consistency` — fresh 32-byte client nonce এবং latest global Anchor receipt-সহ transparency data.

API surface-এর বিস্তারিত: `docs/WITNESS_HTTP_API_V1.md` এবং `docs/WITNESS_TRANSPARENCY_API_V1.md`.

## Verification scope

- Default Go tests, `go vet`, race tests এবং সব development binary build local verification script-এ অন্তর্ভুক্ত.
- PostgreSQL-tagged source compile-only করা যায় temporary placeholder driver দিয়ে; এটা database behavior test নয়.
- `TestSQLWitnessLifecycle` এখন disposable loopback `*_test` database-এ real migration, schema verifier, runtime role grants, advisory lock, anchor, restart ও rollback tests চালানোর জন্য প্রস্তুত.
- Live PostgreSQL, KMS/HSM, Android client, independent infrastructure, production monitoring এবং split-view gossip এখনো যাচাই হয়নি.

## Release gate

08K-কে সম্পন্ন বা production-ready বলার আগে আলাদা Witness database-এ বাস্তব acceptance test, Account/Global Anchor-এর বাস্তব পৃথক deployment, API↔Witness mTLS end-to-end, Enrollment Authority issuer rotation/revocation, production key custody, backup anti-rollback এবং Android pinned-key verification প্রয়োজন।
