# KEEL — Milestone 08K: Enrollment Authority ও issuer-key lifecycle

**Review date:** 11 December 2026  
**Status:** source implementation ও local verification; deployed বা production-ready নয়।

## ১. এই slice-এর উদ্দেশ্য

Witness-এর bootstrap attestation verifier-কে একটি স্থায়ী issuer public key-তে আটকে রাখলে key rotation, retiring-key overlap এবং emergency revocation পরিচালনা করা যায় না। অন্যদিকে Witness-এর ভেতর issuer private key রাখাও trust-boundary ভেঙে দেয়। এই slice-এ Enrollment Authority-কে পৃথক component হিসেবে সংজ্ঞায়িত করা হয়েছে এবং Witness-এ offline-root-signed issuer trust bundle যাচাইয়ের source implementation যোগ করা হয়েছে।

## ২. Enrollment Authority core service

`backend/internal/enrollmentauthority`-এ নিচের contract ও implementation আছে:

- First-device request-এ username, device ID, P-256 device identity public key, device signing public key, Ed25519 account-root public key, device binding signature এবং bootstrap transcript hash আসে। Private key কখনো Authority-তে পাঠানো হয় না।
- Authority নিজে `BootstrapTranscriptHash` পুনর্গণনা করে এবং `VerifyBootstrapDeviceProof` দিয়ে P-256 proof-of-possession যাচাই করে।
- Username, account ID ও bootstrap event-এর unique reservation তৈরি হয়। Account/event ID server-side random; client এগুলো বেছে নিতে পারে না।
- Attestation ১০ মিনিটের জন্য বৈধ। Ed25519 signature তৈরি করে তা verify না করা পর্যন্ত response তৈরি হয় না।
- Attestation database-এ commit হওয়ার পরে তবেই caller-কে ফেরত দেওয়া হয়। Client-এর retry-তে একই stored attestation ফেরে; একই idempotency key দিয়ে আলাদা request এলে conflict হয়। Expired reservation নতুন করে নীরবে issue করা হয় না।
- Idempotency key (কমপক্ষে ১৬ byte random) database-এ raw অবস্থায় রাখা হয় না; SHA-256 hash রাখা হয়।
- `Signer` interface KMS/HSM adapter-এর boundary দেয়। `Ed25519Signer` শুধু local development/test adapter; production key custody নয়।

## ৩. Offline-root-signed issuer trust bundle

`backend/internal/recoverywitness/issuer_trust.go`-এ `RotatingAttestationVerifier` যোগ করা হয়েছে। Witness-এ শুধু offline root-এর public key pin করা হয়; root private key Witness, API বা Enrollment Authority runtime-এ থাকার কথা নয়।

Trust bundle-এ issuer ID, Witness ID, bundle version, previous bundle digest, issue/expiry time এবং issuer public-key set থাকে। Bundle Ed25519 offline root দিয়ে sign হয়। Canonical serialization-এ key ID public key থেকে derive হয়, key record sort করা বাধ্যতামূলক, এবং duplicate/non-canonical record reject হয়।

বর্তমান policy limits:

- Bundle lifetime সর্বোচ্চ ৩০ দিন।
- এক bundle-এ সর্বোচ্চ ৩২টি issuer key।
- একটি issuer key-এর declared validity সর্বোচ্চ ১০ বছর।
- Bundle version অবশ্যই ধারাবাহিক হবে; gap, পুরোনো bundle, fork বা previous-digest mismatch reject হয়।
- Normal rotation-এ পুরোনো ও নতুন key কিছু সময় overlap করতে পারে।
- `RevokedAtUnix` সেট করা হলে ওই key-এর সব attestation তাৎক্ষণিক reject হয়—attestation আগে issue হয়ে থাকলেও।
- প্রতিটি bundle নির্দিষ্ট issuer এবং নির্দিষ্ট Witness ID-তে scoped।

## ৪. Durable anti-rollback state

Witness PostgreSQL schema v4-এ issuer trust high-water mark এবং append-only history যুক্ত হয়েছে। `SQLIssuerTrustStateStore`:

- bundle state ও history একই transaction-এ update করে;
- per-issuer/Witness advisory lock দিয়ে CAS serialize করে;
- history ২৫৬-record keyset batch-এ verify করে;
- missing, skipped, forked বা state/history mismatch হলে fail closed করে;
- current bundle-এর head persisted head-এর সঙ্গে না মিললে পুরোনো verifier process `ErrIssuerTrustRefresh` দেয়।

আরও একটি concurrency hardening যোগ হয়েছে: attestation যাচাই চলাকালে SQL store shared PostgreSQL advisory verification lease ধরে রাখে। Trust rotation/emergency revocation exclusive lock নেয়। ফলে অন্য Witness process-এর rotation একটি চলমান signature verification-এর মাঝখানে commit করতে পারে না। Rotation commit হওয়ার পর stale process পরের request-এ current head mismatch দেখে fail closed হয়।

**সীমাবদ্ধতা:** এই high-water mark Witness database-এ। একই failure domain-এর database এবং backup যদি একসঙ্গে পুরোনো snapshot-এ restore করা হয়, তাহলে শুধু এই table rollback ঠেকাতে পারবে না। আলাদা administrative domain-এর external high-water/monitoring anchor আবশ্যক।

## ৫. Enrollment Authority PostgreSQL store

`SQLStore`-এর schema আলাদা Enrollment Authority database-এর জন্য। Migration command:

- `backend/cmd/enrollment-authority-migrate`
- env: `KEEL_ENROLLMENT_AUTHORITY_MIGRATION_DATABASE_URL`
- actual PostgreSQL driver build করতে `-tags postgres` প্রয়োজন।

Migration owner ও runtime user আলাদা রাখতে হবে। Runtime role-এর permission contract:

- reservation identity column-এ INSERT;
- reservation SELECT;
- শুধু `attestation_json` ও `issued_at` column UPDATE;
- username/account/event/idempotency identity column UPDATE নয়;
- DELETE, TRUNCATE, schema CREATE, table ownership, superuser বা migration privilege নয়।

`sql_integration_test.go`-এ migration repeatability, restricted runtime role, immutable identity columns, DELETE denial এবং concurrent idempotent enrollment পরীক্ষা আছে। Test চালাতে `KEEL_TEST_ENROLLMENT_DATABASE_URL` (বা `KEEL_TEST_DATABASE_URL`) নামে disposable loopback `*_test` database প্রয়োজন।

## ৬. এখনো অসম্পূর্ণ বা production-এ অনুপস্থিত

নিচের বিষয়গুলো ইচ্ছাকৃতভাবে সম্পন্ন বলে দাবি করা হচ্ছে না:

1. Enrollment Authority-এর runnable development HTTPS server ও `/v1/bootstrap` endpoint আছে (`backend/cmd/enrollment-authority`), সঙ্গে local-only keygen helper। তবে production signer, caller authentication, abuse controls ও deployment controls না থাকায় production service এখনো নেই; server production mode reject করে।
2. `cmd/api` এবং `cmd/witness` bootstrap flow-তে Enrollment Authority client ও `RotatingAttestationVerifier`-এর end-to-end wiring এখনো নেই। Witness handler interface rotating verifier গ্রহণ করতে পারে, কিন্তু runnable deployment configuration/bootstrap তৈরি হয়নি।
3. KMS/HSM-backed issuer signer adapter, offline-root signing ceremony, dual-control approval, root-key rotation ও emergency key ceremony বাস্তবায়িত নয়।
4. Live PostgreSQL migration/runtime-role/locking/concurrency tests এই পরিবেশে চালানো যায়নি।
5. Phone verification, anti-bot proof, distributed IP/device throttling এবং operational monitoring এখনো নেই। Development handler-এ কেবল bounded process-local per-IP rate limit আছে; production abuse control নয়।
6. Account Anchor, Global Anchor, Witness ও Enrollment Authority-এর পৃথক cloud account, credentials, backups এবং disaster-recovery drill নেই।

## ৭. Release gate

08K-এর trust chain production use-এর আগে অন্তত:

- বাস্তব PostgreSQL-এ Witness v4 ও Enrollment Authority schema migration;
- আলাদা owner/runtime database user-এ privilege tests;
- rotation/read-lease এবং concurrent CAS live পরীক্ষা;
- independent backup/restore rollback exercise;
- KMS/HSM signer ও offline root key ceremony;
- Enrollment Authority development HTTPS server-কে KMS/HSM-backed production service-এ রূপান্তর + authenticated `cmd/api`/Witness wiring;
- Android registration flow-তে attestation validation এবং account/device anchor proof;
- independent security review.

এই source slice-কে production-ready messenger বা completed 08K বলা যাবে না।


## ৮. Development HTTPS server update — ১১ ডিসেম্বর ২০২৬

`backend/cmd/enrollment-authority`-এ strict HTTPS development server যুক্ত হয়েছে। `GET /healthz`, `GET /readyz`, `POST /v1/bootstrap` route আছে। Request body limit 12 KiB; duplicate JSON key, unknown field, invalid UTF-8, multiple JSON document, query string ও unexpected content encoding reject হয়। `RemoteAddr`-ভিত্তিক bounded per-IP token bucket, 32 concurrent request ceiling এবং generic 409 conflict response আছে; `X-Forwarded-For` বিশ্বাস করা হয় না।

Server startup-এ schema checksum, least-privilege runtime role এবং database singleton advisory lock যাচাই করে। Runtime pool-এ অন্তত দুইটি connection আবশ্যক, কারণ একটি lock-এর জন্য pinned থাকে। `GET /readyz` database ping করে। HTTPS listener TLS 1.3 minimum enforce করে।

`backend/cmd/enrollment-authority-keygen` local-development Ed25519 key তৈরি করে; path আগে থেকে থাকলে overwrite করে না এবং permission `0600` করে। Server-এর current file-backed signer ও keygen production key custody নয়। Server `KEEL_ENV=production` হলে startup reject করে।

এই source এখনও `cmd/api` বা runnable Witness process থেকে call হয় না; end-user onboarding Android-এ যুক্ত হয়নি। Per-IP limiter process-local, reverse-proxy aware বা distributed নয়। Phone verification/CAPTCHA নেই। তাই service-টি executable development component, production identity provider নয়। Configuration ও route details: `docs/ENROLLMENT_AUTHORITY_HTTP_RUNBOOK_BN.md` এবং `docs/MILESTONE_08K_ENROLLMENT_AUTHORITY_SERVER_BN.md`।
