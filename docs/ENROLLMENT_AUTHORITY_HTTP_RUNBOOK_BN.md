# KEEL Enrollment Authority — Development HTTPS Runbook

**তারিখ:** ১১ ডিসেম্বর ২০২৬  
**অবস্থা:** runnable development service; production deployment নিষিদ্ধ।

এই runbook শুধু local/isolated development environment-এর জন্য। বর্তমান server file-backed Ed25519 development signer ব্যবহার করে। Production-এর আগে KMS/HSM signer adapter, offline-root custody, distributed abuse controls, independent infrastructure এবং পূর্ণ API/Witness integration আবশ্যক।

## ১. নতুন command

- Server: `backend/cmd/enrollment-authority`
- Development key generator: `backend/cmd/enrollment-authority-keygen`
- Database migration: `backend/cmd/enrollment-authority-migrate`
- HTTP handler/service: `backend/internal/enrollmentauthority`

Server default-এ `127.0.0.1:8446`-এ bind করে। Numeric loopback ছাড়া অন্য address হলে `KEEL_ENROLLMENT_AUTHORITY_DEV_ALLOW_REMOTE=1` স্পষ্টভাবে দিতে হয়; এটি কেবল isolated test network-এর জন্য, production switch নয়।

## ২. Development issuer key তৈরি

Backend directory থেকে:

```sh
go build -o keel-enrollment-authority-keygen ./cmd/enrollment-authority-keygen
./keel-enrollment-authority-keygen /secure/local/path/keel-enrollment-issuer-dev.pem
```

Command existing file overwrite করে না, PKCS#8 Ed25519 PEM তৈরি করে এবং file permission `0600` নিশ্চিত করে। এটি terminal-এ `issuer_key_id` ও base64url public key দেখায়। Private key output বা log করে না। **এই generated key শুধু development/test-এর জন্য।**

## ৩. Database ও migration

Enrollment Authority-এর database API, Witness, Account Anchor এবং Global Anchor-এর database থেকে আলাদা হতে হবে। Migration owner এবং runtime role আলাদা রাখুন।

Migration binary build:

```sh
go build -tags postgres -o keel-enrollment-authority-migrate ./cmd/enrollment-authority-migrate
```

Migration চালাতে `KEEL_ENV=development` এবং `KEEL_ENROLLMENT_AUTHORITY_MIGRATION_DATABASE_URL` দিন। এটি dedicated Enrollment Authority database-এর schema-owner connection হবে। URL-এ `sslmode=verify-full` ব্যবহার করুন; শুধু loopback development PostgreSQL হলে `sslmode=disable` অনুমোদিত।

Migration-এর পর runtime user-কে কেবল নিচের privilege দিন:

- schema `USAGE`;
- reservation table `SELECT`;
- `idempotency_key_hash`, `request_digest`, `username`, `account_id`, `bootstrap_event_id` column-এ `INSERT`;
- শুধু `attestation_json`, `issued_at` column-এ `UPDATE`;
- schema migration ledger-এ `SELECT`;
- কোনো ownership, superuser, CREATEROLE/CREATEDB, replication, BYPASSRLS, schema CREATE, table-level INSERT/UPDATE, DELETE বা TRUNCATE নয়।

Migration command schema install ও checksum যাচাই করে; server startup-এ schema এবং runtime-role privilege পুনরায় যাচাই হয়। Server একটি pinned PostgreSQL connection-এ singleton advisory lock ধরে রাখে। তাই connection pool-এর `KEEL_ENROLLMENT_AUTHORITY_DB_MAX_OPEN_CONNS` অবশ্যই কমপক্ষে ২ হতে হবে।

## ৪. HTTPS ও environment

Server binary:

```sh
go build -tags postgres -o keel-enrollment-authority ./cmd/enrollment-authority
```

নিচের environment variable-গুলো configure করুন:

| Variable | প্রয়োজনীয় মান |
|---|---|
| `KEEL_ENV` | `development` (production mode ইচ্ছাকৃতভাবে reject হবে) |
| `KEEL_ENROLLMENT_AUTHORITY_LISTEN_ADDR` | default `127.0.0.1:8446` |
| `KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL` | dedicated DB-এর least-privilege runtime URL |
| `KEEL_ENROLLMENT_AUTHORITY_DB_MAX_OPEN_CONNS` | default 20; কমপক্ষে 2 |
| `KEEL_ENROLLMENT_AUTHORITY_DB_MAX_IDLE_CONNS` | default 5; max-open-এর বেশি নয় |
| `KEEL_ENROLLMENT_AUTHORITY_ISSUER_ID` | deployment-এ নির্দিষ্ট stable issuer ID |
| `KEEL_ENROLLMENT_AUTHORITY_ISSUER_KEY_ID` | keygen command প্রদত্ত derived key ID |
| `KEEL_ENROLLMENT_AUTHORITY_WITNESS_ID` | যে Witness এই attestation গ্রহণ করবে তার stable ID |
| `KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE` | keygen command-এ তৈরি dev-only PKCS#8 PEM, mode 0600 |
| `KEEL_ENROLLMENT_AUTHORITY_TLS_CERT_FILE` | HTTPS certificate chain |
| `KEEL_ENROLLMENT_AUTHORITY_TLS_KEY_FILE` | HTTPS private key, regular non-symlink file, group/other permission নেই |
| `KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE` | API/service client certificate chain যাচাইয়ের CA bundle |
| `KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256` | অনুমোদিত client leaf certificate-এর DER SHA-256 fingerprint; comma-separated 64-hex values |
| `KEEL_ENROLLMENT_AUTHORITY_DEV_ALLOW_REMOTE` | শুধু isolated test network-এ remote bind প্রয়োজন হলে `1` |

Database URL-এ password shell history বা command-line argument-এ না দিয়ে protected environment/secret injection ব্যবহার করুন। TLS cert-এ configured service host-এর SAN থাকতে হবে। Server minimum TLS 1.3 enforce করে এবং client certificate বাধ্যতামূলকভাবে যাচাই করে (`tls.RequireAndVerifyClientCert`)। Certificate প্রথমে `CLIENT_CA_FILE`-এর CA chain দিয়ে verify হয়; তারপর leaf certificate-এর DER SHA-256 fingerprint অবশ্যই exact allowlist-এ থাকতে হবে। API client certificate fingerprint allowlist-এ না থাকলে TLS handshake ব্যর্থ হবে। Certificate rotation-এর সময় পুরোনো ও নতুন fingerprint সীমিত overlap window-তে allowlist-এ রাখতে হবে; rotation শেষে পুরোনো fingerprint সরিয়ে ফেলতে হবে।

## ৫. HTTP contract

| Method | Path | আচরণ |
|---|---|---|
| `GET` | `/healthz` | process liveness; database availability প্রমাণ করে না |
| `GET` | `/readyz` | service config ও PostgreSQL ping যাচাই করে |
| `POST` | `/v1/bootstrap` | first-device PoP যাচাই করে signed bootstrap attestation ফেরায় |

`POST /v1/bootstrap`-এ `Content-Type: application/json` আবশ্যক। Request body সর্বোচ্চ ১২ KiB; unknown field, duplicate JSON key, invalid UTF-8, multiple JSON document, non-identity content encoding, query parameter এবং non-HTTPS request reject হয়। Client-কে অন্তত ১৬ random byte-এর base64url idempotency key দিতে হবে।

সফল request HTTP `201` এবং signed `BootstrapAttestation` ফেরায়। একই idempotency key ও একই request fingerprint exact stored attestation ফেরায়। Username conflict, idempotency conflict এবং expired replay এক public `409 enrollment_conflict` response ব্যবহার করে, যাতে username আগে reserve আছে কি না আলাদা করে বোঝা না যায়।

## ৬. Abuse control ও অপারেশন সীমা

বর্তমান handler-এর per-IP token bucket প্রতি process-এ সীমিত: burst ৬, refill ০.১ request/second; active enrollment concurrency সর্বোচ্চ ৩২; rate-limit map সর্বোচ্চ ৪০৯৬ entry। `RemoteAddr`-এর IP ব্যবহার হয়; `X-Forwarded-For` বা অন্য forwarded header বিশ্বাস করা হয় না। ফলে reverse proxy-এর পেছনে রাখলে সব request proxy IP-তে collapse হতে পারে। Trusted-proxy parsing বা distributed rate limiter এই implementation-এ নেই।

Phone/SMS verification, CAPTCHA/attestation anti-bot, device reputation, country/ASN risk controls, distributed throttling এবং operational alerting নেই। এই কারণে endpoint-টি public internet-এ production registration traffic নিতে পারবে না।

## ৭. Production gate

- [ ] Hardware/KMS-backed `Signer` implementation; private key process memory/file-এ নয়।
- [ ] Offline root private key custody, dual-control signing/rotation/revocation ceremony।
- [ ] Production-grade distributed rate limiting, anti-bot/phone proof, abuse monitoring ও incident response।
- [ ] Dedicated database/account, independent backup/restore domain এবং rollback drill।
- [ ] Runnable `cmd/witness` deployment: rotating issuer verifier, high-water DB, per-account Anchor + Global Anchor adapters and private registration listener with server-side mTLS/fingerprint checks।
- [ ] `cmd/api` → Enrollment Authority → Witness → API database bootstrap orchestration এখন source-level ও in-memory HTTPS E2E-তে যুক্ত; live PostgreSQL, independent processes, actual server-side Witness mTLS and failure/restart acceptance remain outstanding।
- [ ] Android first-device registration, attestation signature/key ID/Witness scope/expiry validation।
- [ ] Live PostgreSQL 18.7 migrations, least-privilege role, singleton lock ও concurrent idempotency acceptance।
- [ ] Independent cryptographic/security review।

বর্তমান Enrollment Authority server runnable এবং mTLS-protected, আর `cmd/api`-তে `/v2/accounts/bootstrap` source-level orchestration আছে। তবে `cmd/witness` executable/server-side mTLS listener এখনো নেই; বাস্তব স্বাধীন services, live PostgreSQL, KMS/HSM এবং Android flow ছাড়া এটিকে production identity authority বা সম্পূর্ণ bootstrap deployment বলা যাবে না।
