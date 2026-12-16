# KEEL — Enrollment Authority HTTPS server security review

**Review date:** ১১ ডিসেম্বর ২০২৬  
**Scope:** নতুন `internal/enrollmentauthority/http.go`, `cmd/enrollment-authority`, `cmd/enrollment-authority-keygen`, SQL runtime lock/readiness integration।  
**Disposition:** local development slice; production deployment অনুমোদিত নয়।

## ১. Closed in source

### 1.1 Unbounded request parsing

**Finding:** Public registration JSON parser-এ oversized বা ambiguous JSON request CPU/memory pressure এবং parser-differential risk তৈরি করতে পারত।

**Change:** 12 KiB body cap, unknown-field rejection, recursively duplicate JSON-key rejection (escaped key-name normalization-সহ), invalid UTF-8 rejection, one-document-only rule, query rejection এবং unsupported content-encoding rejection যোগ হয়েছে।

### 1.2 Registration abuse / username probing

**Finding:** Duplicate username এবং idempotency conflict আলাদা public response দিলে account-name enumeration সহজ হয়। Unlimited retry reservation abuse তৈরি করতে পারে।

**Change:** একই generic `409 enrollment_conflict`, per-process bounded IP token bucket (burst 6, refill 0.1/s), সর্বোচ্চ 4096 IP state entry এবং 32 concurrent enrollment ceiling। `X-Forwarded-For` trusted input নয়; RemoteAddr IP-ই ব্যবহৃত হয়।

**Residual:** এটি global/distributed limiter নয়। বহু instance, NAT, carrier network বা reverse proxy deployment-এ effective protection যথেষ্ট নয়। Phone verification, CAPTCHA, device attestation reputation, ASN risk, global quota ও monitoring নেই।

### 1.3 Runtime database role এবং singleton ownership

**Finding:** একই Enrollment Authority database-এ duplicate service process চালু হলে operational ambiguity ও key-use coordination সমস্যা হতে পারে। Privileged DB roles compromise impact বাড়ায়।

**Change:** startup-এ migration checksum, runtime-role privilege যাচাই, pinned-connection PostgreSQL advisory singleton lock, lock-loss monitor ও request/readiness gate যোগ হয়েছে। Runtime role superuser, CREATEROLE, CREATEDB, replication, BYPASSRLS, table owner/owner-role member হতে পারবে না। Max-open connection অন্তত ২ হতে হবে; একটি lock connection-এর জন্য pinned থাকে।

**Residual:** PostgreSQL বাস্তবে চালানো হয়নি; lock, grants, role properties এবং failure/restart behavior SQL integration test-এ আছে কিন্তু এই পরিবেশে execute হয়নি।

### 1.4 Development signing-key handling

**Finding:** Local issuer key ব্যবহার করলে file permission দুর্বল বা symlink substitution key compromise ঘটাতে পারে।

**Change:** keygen O_EXCL দিয়ে existing path overwrite করে না, PKCS#8 Ed25519 PEM লেখে এবং `0600` permission enforce করে। Server startup regular non-symlink private key file ছাড়া চলবে না। Server non-development `KEEL_ENV` reject করে।

**Residual:** File-backed key development-only; process memory ও host compromise থেকে সুরক্ষা দেয় না। KMS/HSM signer adapter, offline root custody, dual-control, root rotation/revocation ceremony নেই।

### 1.5 Singleton lock loss

**Finding:** শুধু periodic monitor থাকলে lock হারানোর পর monitor পরবর্তী tick পর্যন্ত enrollment request চালু রাখতে পারে।

**Change:** HTTP handler-এ operational gate যুক্ত; `/readyz` ও প্রতিটি bootstrap request-এ pinned database session-এর lock ownership চেক করা হয়। Gate error হলে 503 fail closed। Background monitor process-কে বন্ধ করে।

## ২. Deliberate trust-boundary choices

- First-device clients-এর আগে থেকে internal mTLS certificate নেই; তাই development enrollment endpoint TLS 1.3 transport + P-256 device proof-of-possession ব্যবহার করে, internal Anchor mTLS pattern নয়।
- Handler কোনো forwarded IP header বিশ্বাস করে না। TLS reverse proxy ব্যবহার হলে proxy IP limiter-এর key হবে; trusted-proxy model এখনো সংজ্ঞায়িত নয়।
- `/healthz` শুধু process liveness; `/readyz` service signer consistency ও SQL ping পরীক্ষা করে।
- Raw idempotency token database-এ নয়, SHA-256 digest হিসেবে থাকে। Stored attestation return-এর আগে issuer signature ও immutable reservation binding পুনরায় যাচাই হয়।

## ৩. Open critical / high gates

1. **No API/Witness wiring:** `cmd/api`-র legacy `POST /v1/accounts/bootstrap` এখনো registration-token-based local account creation ব্যবহার করে। এটি Enrollment Authority call করে না; Witness-এর `RotatingAttestationVerifier`-এ attestation যাচাইও হয় না।
2. **No service-to-service authentication contract:** Android → API → Enrollment Authority, না Android → Enrollment Authority direct—production topology ও caller authorization নির্ধারিত হয়নি। Server বর্তমানে public TLS endpoint; client mTLS বা API caller allowlist নেই।
3. **No KMS/HSM custody:** production issuer private key custody ও signer implementation নেই।
4. **No distributed abuse protection:** process-local token bucket development safeguard মাত্র। Phone/SMS verification, anti-bot এবং monitoring অনুপস্থিত।
5. **No live PostgreSQL:** migration, least-privilege runtime role, concurrent idempotency, singleton lock, restart ও connection-loss tests execute হয়নি।
6. **No independent infrastructure:** separate cloud account, credential, backup/restore, external rollback monitor ও disaster-recovery drill নেই।
7. **No Android onboarding:** mobile client attestation parsing, issuer-key trust bundle pinning, signature/time/Witness-scope verification এবং account-anchor root registration করা হয়নি।

## ৪. Verification evidence

- `go test ./...` — passed.
- ১৫টি Go package-এর `go test -race -count=1` serial execution — passed.
- `go vet ./...` — passed.
- ৮টি default Go binary individually built — passed.
- Crypto self-test — ৬০ checks passed.
- GitHub Actions full-SHA pin audit — ৩ workflow passed; YAML parse passed.
- PostgreSQL-tagged source/test compile-only check using temporary empty local `github.com/lib/pq` placeholder — passed. এটি driver বা DB পরীক্ষা নয়।
- Real `github.com/lib/pq` download failed because DNS resolution for `proxy.golang.org` was refused. No PostgreSQL/Docker/Podman/psql/postgres binary exists in this environment.

## ৫. Release decision

**Do not deploy this service to the public internet and do not treat it as a production identity authority.** It is a runnable development HTTPS component with local safeguards. Before production, complete API/Witness authenticated flow, KMS/HSM/offline-root custody, distributed abuse prevention, live PostgreSQL acceptance and independent audit.
