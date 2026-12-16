# KEEL — 08K Enrollment Authority HTTPS service implementation

**তারিখ:** ১১ ডিসেম্বর ২০২৬  
**Status:** runnable development service ও HTTP contract; production use নিষিদ্ধ, API/Witness end-to-end wiring অসম্পূর্ণ।

## ১. কী যুক্ত হয়েছে

- `backend/internal/enrollmentauthority/http.go`: strict HTTPS-only enrollment endpoint, `/healthz`, `/readyz`, bounded request body, duplicate/unknown JSON key rejection, fixed concurrency ceiling, bounded per-IP token bucket, generic conflict response এবং security headers।
- `backend/cmd/enrollment-authority`: dedicated PostgreSQL DB-তে runtime connection, migration checksum/runtime-role checks, pinned singleton advisory lock, development signer initialization, TLS 1.3 listener, graceful shutdown ও lock-loss monitor।
- `backend/cmd/enrollment-authority-keygen`: local-development PKCS#8 Ed25519 key generation; O_EXCL, `0600`, no-overwrite behavior; derived issuer key ID ও public key output।
- SQLStore readiness ও singleton runtime lock methods।
- PostgreSQL integration test-এ runtime lock exclusivity/readiness assertion যোগ হয়েছে।
- Backend CI এবং `tools/verify-local.sh`-এ নতুন server/helper build যুক্ত হয়েছে।

## ২. Trust/security boundaries

First-device client সাধারণত আগে থেকে mTLS client certificate পায় না; তাই registration endpoint-এ end-user mTLS চাপানো হয়নি। বদলে server সরাসরি HTTPS/TLS 1.3 চালায় এবং application layer-এ P-256 device proof-of-possession যাচাই করে। Internal service-to-service Account Anchor/Global Anchor mTLS configuration-এর মতো এটি একই authentication model নয়।

Issuer signing key server-side PKCS#8 file থেকে load হয় কেবল development mode-এ। Production environment-এ binary startup ইচ্ছাকৃতভাবে reject করে। Production-এর জন্য `Signer` interface-এ KMS/HSM adapter যোগ করা প্রয়োজন।

Per-IP rate limiter process-local ও bounded। `X-Forwarded-For` গ্রহণ করা হয় না; trusted-proxy configuration বা distributed limit store নেই। Phone verification, CAPTCHA, bot detection, device reputation এবং distributed abuse protection-ও নেই।

## ৩. API behavior

- `GET /healthz`: liveness only।
- `GET /readyz`: service configuration ও store ping।
- `POST /v1/bootstrap`: JSON body-তে `BootstrapRequest`; valid first-device proof হলে HTTP 201 signed attestation।
- Duplicate JSON key, unknown field, malformed UTF-8, multiple JSON value, query string, unexpected content encoding, missing/wrong content type ও 12 KiB-এর বেশি body reject হয়।
- Username unavailable, idempotency conflict ও expired attestation replay—সবগুলো public `409 enrollment_conflict` দিয়ে প্রকাশ করা হয়।
- Response `no-store`; কোনো credential/request body log করা হয় না।

## ৪. যা এখনো হয়নি

- `cmd/api` এখনো Enrollment Authority endpoint call করে না।
- Witness server executable/configuration-এ versioned rotating issuer trust store wiring সম্পূর্ণ নয়।
- Enrollment Authority client-এর server-to-server authentication/authorization contract এখনো আলাদা করে নির্ধারিত হয়নি।
- Android app first-device onboarding এখনো এই HTTPS endpoint ব্যবহার করে না।
- KMS/HSM, offline root key ceremony, live database acceptance এবং deployed infrastructure নেই।

## ৫. পরবর্তী acceptance gate

1. বাস্তব PostgreSQL 18.7-এ migration + least-privilege runtime account + singleton lock + concurrent idempotency পরীক্ষা।
2. Witness-এ issuer trust bundle read/refresh এবং server process bootstrap configuration।
3. API ও Enrollment Authority-এর authenticated service-to-service protocol, retry, timeout, replay ও failure behavior।
4. Android client attestation verification ও Account Anchor root-registration handshake।
5. Production KMS/HSM ও operational security controls-এর independent review।

এই source implementation `08K complete` বা production readiness প্রমাণ করে না।
