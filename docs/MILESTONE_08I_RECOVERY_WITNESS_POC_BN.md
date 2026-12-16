# KEEL — Milestone 08I: Recovery Witness Proof of Concept

এই ধাপে আগের audit-এ চিহ্নিত Recovery Envelope rollback ঝুঁকির জন্য একটি পরীক্ষাযোগ্য cryptographic core তৈরি হয়েছে। এটি আলাদা, স্বাধীন Witness service-এর বিকল্প নয়; production anti-rollback এখনো চালু হয়নি।

## কেন এটি প্রয়োজন

Account Root Ed25519 signature প্রমাণ করে Recovery Envelope অনুমোদিত। কিন্তু ওই signature একা প্রমাণ করে না যে সার্ভার সর্বশেষ Envelope-টাই ফেরত দিয়েছে। পুরোনো কিন্তু বৈধভাবে signed Envelope replay হতে পারে; বিশেষ করে নতুন ফোনে আগে থেকে কোনো version checkpoint না থাকলে।

## এই ধাপে কী তৈরি হয়েছে

`backend/internal/recoverywitness` package-এ:

- Immutable Account Root Public Key registration-এর reference model।
- Canonical Recovery Envelope payload-এর Account Root Ed25519 signature verification।
- Per-account strict monotonic version enforcement: প্রথম version 1, পরেরটি `previous + 1`।
- Exact same-version/same-digest retry idempotent; same-version fork, rollback ও version gap rejected।
- 256-bit client nonce-এ bound 60-second signed checkpoint।
- Checkpoint-এ Witness-নিবন্ধিত Account Root Public Key-ও স্বাক্ষরিতভাবে থাকে; নতুন ফোন Recovery Kit থেকে পাওয়া Root Public Key-এর সঙ্গে এটি মিলিয়ে নেবে।
- Checkpoint signature, Witness ID, account, version, exact payload digest, root public key, nonce, issue time ও expiry verification।
- Malformed Ed25519 private key, malformed field lengths, wrong account, forged root signature, expired/replayed checkpoint এবং tampering rejection।
- 32টি concurrent identical append-এর race test।

## পরীক্ষার ফলাফল

- Recovery Witness-এর ৮টি Go test পাস।
- Witness package statement coverage: 82.1%।
- `go test -count=1 ./...` পাস।
- `go test -race -count=1 ./...` পাস।
- `go vet ./...` পাস।
- Default backend executable build পাস।
- Recovery Envelope self-test 32, Root Recovery Payload 8, Bouncy Castle root signer 20 — মোট 60টি cryptographic self-test পাস।
- Android, Backend ও Compose YAML files parse/validate হয়েছে।

## যা এখনো production-ready নয়

`MemoryWitness`-এর state RAM-এ থাকে এবং restart-এ হারায়। এই package-এ deployable HTTP service, persistent monotonic store, independent account-root registration verification, KMS/HSM signing key, witness key rotation, network endpoints, Android-এর pinned witness key, direct client-to-witness request বা independent audit নেই। তাই এটিকে শুধু reference model / proof-of-concept হিসেবে বিবেচনা করতে হবে।

## Production rollout-এর বাধ্যতামূলক শর্ত

1. Witness আলাদা administration, credentials, cloud account, storage ও failure domain-এ host করতে হবে।
2. Root Public Key registration authenticated account-bootstrap transcript থেকে যাচাই করতে হবে; primary API-এর কথায় অন্ধভাবে key নিবন্ধন করা যাবে না।
3. Witness head durable, transactionally monotonic storage-এ রাখতে হবে; একই database/backup থেকে primary server-এর সঙ্গে rollback হওয়া চলবে না।
4. Witness signing private key KMS/HSM-এ রাখতে হবে; key rotation ও app-pinned key-set policy লাগবে।
5. Android client 256-bit nonce নিজে তৈরি করে Witness-কে সরাসরি query করবে। Primary API দিয়ে proxy করলে compromised primary server stale checkpoint replay করাতে পারে।
6. Witness checkpoint account, envelope version, exact canonical payload digest, Root Public Key, nonce ও short expiry bind করবে।
7. Witness unreachable হলে existing local data অক্ষত রাখতে হবে, কিন্তু backup/recovery fresh বলে UI-তে দেখানো যাবে না। Retry idempotent হবে।
8. Database rollback, witness outage, region loss এবং recovery replay drill; এরপর independent security review।

## পরবর্তী কাজ

- Witness HTTP API contract ও authenticated bootstrap registration।
- Witness-এর জন্য আলাদা durable PostgreSQL-backed service।
- Android-এ pinned Witness Public Key ও checkpoint verification।
- Recovery flow-তে fail-closed witness check।
- PostgreSQL tagged integration-এর CI result যাচাই।
- তারপর MLS Android POC এবং দুই ডিভাইসের বাস্তব E2EE পরীক্ষা।

বিস্তারিত protocol ও সীমাবদ্ধতা: `docs/RECOVERY_WITNESS_POC.md`।
