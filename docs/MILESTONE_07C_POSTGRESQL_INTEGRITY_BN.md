# KEEL — Milestone 07C: PostgreSQL Integration & Migration Integrity

তারিখ: ১০ ডিসেম্বর ২০২৬

## এই ধাপে কী পরিবর্তন হয়েছে

### ১. Migration ledger fail-closed যাচাই

আগের migration runner প্রয়োগ করা migration-এর নাম ও SHA-256 বদলে গেলে startup বন্ধ করত। কিন্তু কোনো পুরোনো migration file নতুন binary থেকে বাদ পড়ে গেলে ডেটাবেজে সেই applied version আছে কি না, সেটি পুরো ledger থেকে যাচাই করত না।

এখন startup-এর সময় `keel_schema_migrations`-এর সম্পূর্ণ তালিকা পড়া হয়। নিচের যেকোনো অবস্থায় migration runner rollback করে startup ব্যর্থ করবে:

- Database-এ এমন applied version আছে যা বর্তমান binary-তে নেই।
- Applied migration-এর filename/name বদলে গেছে।
- Applied migration-এর SHA-256 বদলে গেছে।
- কোনো পুরোনো version pending থাকা অবস্থায় তার পরের version applied পাওয়া যায়।

Pending migration batch একই transaction ও PostgreSQL advisory lock-এর মধ্যে চলে।

### ২. Migration regression tests

নতুন test-গুলো নিশ্চিত করে:

- Binary থেকে applied migration file বাদ গেলে startup fail করে।
- Applied migration history-তে gap থাকলে পরবর্তী migration চালানোর আগেই fail করে।
- Checksum mismatch হলে transaction rollback হয়।

### ৩. PostgreSQL HTTP recovery integration test

`postgres` build tag-এ নতুন `TestPostgresHTTPRecoveryLifecycle` যোগ হয়েছে। CI-এর বাস্তব PostgreSQL service-এ এটি:

1. V2 account bootstrap করে এবং Account Root Ed25519 Public Key bind করে।
2. P-256 device-key challenge login সম্পন্ন করে।
3. Root-signed Recovery Envelope HTTP API দিয়ে upload করে।
4. API server ও SQL connection pool বন্ধ করে পুনরায় খুলে session এবং envelope persistence যাচাই করে।
5. নতুন ডিভাইসের Root Recovery Challenge নেয়।
6. Challenge-bound Recovery Envelope restore করে এবং KDF bytes ও Root Signature যাচাই করে।
7. Root-authorized recovery সম্পন্ন করে।
8. পুরোনো Session বাতিল এবং challenge replay প্রত্যাখ্যান নিশ্চিত করে।

### ৪. SQL concurrency tests

PostgreSQL repository integration suite-এ যোগ হয়েছে:

- একই পরবর্তী Recovery Envelope version একসঙ্গে আটটি writer দিয়ে লিখলে ঠিক একটি সফল হবে।
- একই authentication challenge আটটি concurrent consumer ব্যবহার করলে ঠিক একটি সফল হবে; অন্যগুলো replay হিসেবে প্রত্যাখ্যাত হবে।

### ৫. CI

Backend workflow-তে PostgreSQL 18.7 service চালু থাকে। এখন PostgreSQL-tagged race test সব package-এ চলে, যাতে HTTP-level recovery integration test-ও race detector-এর আওতায় থাকে।

## স্থানীয় পরীক্ষার ফলাফল

সর্বশেষ সোর্স থেকে চালানো হয়েছে:

- `./tools/verify-local.sh` — Go tests, race detector, vet, development build, ৬০টি crypto self-test পাস।
- PostgreSQL-tagged packages-এর compile-only check — সাময়িক local blank import stub দিয়ে পাস।

## যা এখনো অসম্পূর্ণ

এই execution environment-এ PostgreSQL server, Docker/Podman ও `psql` নেই। `github.com/lib/pq` download-এর জন্য Go proxy DNS-ও ব্যর্থ। তাই:

- বাস্তব PostgreSQL driver build এখানে চালানো যায়নি।
- Live migrations বা SQL repository test চালানো হয়নি।
- নতুন HTTP-level PostgreSQL recovery integration test বাস্তব ডেটাবেজে চালানো হয়নি।

CI-তে `postgres:18.7-bookworm` service-এ পুরো tagged integration suite পাস না হওয়া পর্যন্ত Milestone 07 সম্পূর্ণ বলা যাবে না।

## Release status

**Milestone 07 — Code/CI path strengthened; live PostgreSQL verification pending.**

এই ধাপের পরিবর্তন production deployment অনুমোদন করে না। Full E2EE, Android device validation, backup/restore drill, independent Witness hosting এবং external security audit এখনো release gate।
