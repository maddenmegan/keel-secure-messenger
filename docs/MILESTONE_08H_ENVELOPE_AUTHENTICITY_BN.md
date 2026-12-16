# KEEL — Milestone 08H: Recovery Envelope Authenticity Hardening

তারিখ: ৯ ডিসেম্বর ২০২৬

## Audit-এ পাওয়া সমস্যা

Backend upload-এর সময় Account Root Ed25519 signature যাচাই করছিল, কিন্তু signature-টি database/store-এ রাখছিল না এবং restore response-এ ফেরত দিত না। ফলে নতুন Android device envelope download করার পর Account Root Public Key দিয়ে independently verify করতে পারত না যে metadata ও ciphertext root authority দিয়ে অনুমোদিত।

আরেকটি সমস্যা ছিল `kdf_parameters` PostgreSQL JSONB-তে রাখা। JSONB whitespace/format normalize করে; অথচ root signature exact byte string-এর ওপর তৈরি হয়। তাই PostgreSQL থেকে ফেরত পাওয়া KDF metadata signed payload-এর byte representation বদলে দিতে পারত।

## সংশোধন

- `store.RecoveryEnvelope`-এ `RootSignature` যোগ হয়েছে।
- Memory, File ও SQL store signature bytes defensive-copy/persist করে।
- নতুন envelope writes-এ ৬৪-byte Ed25519 signature বাধ্যতামূলক।
- Restore API database থেকে পাওয়া signature root public key দিয়ে আবার যাচাই করে।
- Restore response-এ `root_signature` ফেরত দেয়; client প্রথমে Recovery Secret দিয়ে AES-GCM authenticated decryption করে, bundle থেকে Root Public Key derive করে, তারপর signature independently verify করবে। Root Seed bundle-এর ভেতরে থাকায় decryption-এর আগেই signature verify করা সম্ভব নয়।
- Canonical KDF JSON bytes ছাড়া signed upload গ্রহণ করা হবে না।
- Migration 006 KDF metadata-কে JSONB থেকে BYTEA-তে রূপান্তর করে এবং `root_signature` column যোগ করে।
- পুরোনো unsigned envelopes snapshot/DB থেকে পড়া যাবে, কিন্তু restore endpoint fail-closed করবে যতক্ষণ না নতুন root-signed envelope version upload করা হয়।

## পরীক্ষা

- Go unit tests: locally passed.
- Go race tests: locally passed.
- `go vet`: locally passed.
- HTTP test: tampered metadata rejection, non-canonical KDF rejection, successful restore-এর signature verification এবং legacy fail-closed behavior contract।
- SQL scripted tests: signature ও KDF bytes exact persistence।
- Migration 006 regression test: existing rows না মুছে `BYTEA` conversion ও signature column নিশ্চিত করে।
- Restore HTTP response-এ `Cache-Control: no-store` regression test।
- Live PostgreSQL 18.7 integration: এই runtime-এ PostgreSQL executable নেই এবং `github.com/lib/pq` download DNS failure-এর কারণে চালানো যায়নি; CI workflow-তে disposable PostgreSQL service job আছে, কিন্তু বাহ্যিক CI run status এখানে যাচাই করা হয়নি।
- Android Gradle/device test: pending।

## সীমাবদ্ধতা

এই milestone E2EE messaging নয়। Recovery envelope-টি এখনও client-side wrap/unwrap ও real Android HTTP orchestration-এর সঙ্গে সম্পূর্ণ যুক্ত হয়নি। Legacy unsigned envelope restore এই build-এ ইচ্ছাকৃতভাবে বন্ধ।


## অতিরিক্ত সীমাবদ্ধতা: Anti-rollback

Account Root Signature envelope-এর authenticity প্রমাণ করে, কিন্তু শুধু signature দিয়ে প্রমাণ হয় না যে সার্ভার সবচেয়ে নতুন envelope-টাই ফেরত দিয়েছে। কোনো পুরোনো কিন্তু বৈধভাবে signed envelope database snapshot থেকে replay করা সম্ভব হতে পারে। আগে থেকে version দেখে রাখা trusted device rollback ধরতে পারে; কিন্তু সব device হারিয়ে emergency recovery করলে সেই local high-water mark থাকে না। Production-এ rollback-resistant recovery দাবি করার আগে independently verifiable append-only transparency log বা অন্য trusted monotonic checkpoint দরকার। বর্তমান implementation confidentiality ও envelope authenticity দেয়, কিন্তু all-devices-lost অবস্থায় সম্পূর্ণ anti-rollback guarantee দেয় না।
