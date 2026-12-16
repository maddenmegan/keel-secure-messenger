# KEEL — Milestone 08C: Android Root Signing Adapter

## এই ধাপে কী হয়েছে

Milestone 08B-তে backend Ed25519 Account Root Public Key দিয়ে নতুন ডিভাইসের Recovery Signature যাচাই করতে পারত। কিন্তু Android-এ Recovery Envelope থেকে পাওয়া ৩২-byte Root Seed দিয়ে সেই signature বানানোর বাস্তব adapter ছিল না। এবার সেটির ভিত্তি যুক্ত হয়েছে।

### নতুন source

- `crypto/AccountRootEd25519.java`: Bouncy Castle Java LTS-এর Ed25519 lightweight API ব্যবহার করে Root Public Key derive, V2 Recovery Signature তৈরি ও local verification।
- `crypto/RootRecoveryPayload.java`: Go backend-এর সঙ্গে হুবহু মেলা canonical V2 bootstrap/recovery payload তৈরি; account/challenge/device ID, username, 32-byte challenge এবং P-256 SPKI validation।
- `DeviceKeyManager.signInitialDeviceBootstrapV2`: প্রথম ডিভাইসের Keystore P-256 Identity Key দিয়ে Account Root Public Key-কে bootstrap signature-এ bind করে।
- `AccountRootEd25519Test.java`: RFC 8032 test vector, signature context binding, invalid input এবং bootstrap wire format tests।

### Dependency

`org.bouncycastle:bcprov-lts8on:2.73.14`। Bouncy Castle ৮ ডিসেম্বর ২০২৬-এ 2.73.14 LTS প্রকাশ করেছে; এই LTS line-এর সাধারণ আপডেট ২০২৭ সালের শেষ পর্যন্ত এবং নিরাপত্তা-সংক্রান্ত প্যাচ ২০২৮ সালের শেষ পর্যন্ত দেওয়ার পরিকল্পনা রয়েছে। Root Seed recovery envelope থেকে recoverable হতে হয়, তাই সেটি Android Keystore-এর non-exportable device key নয়। Root Seed শুধু জরুরি operation চলাকালে memory-তে ব্যবহার করা হয়।

### স্থানীয় পরীক্ষার ফল

- `./tools/crypto-selftest/run.sh`: 32 envelope checks (including RFC 5869 and a fixed v1 golden ciphertext fixture) + 8 root-recovery/wire-format checks + 11 Bouncy Castle Ed25519 checks = **51 checks passed**.
- Go unit tests, race tests, `go vet`, backend build: পাস।
- Android Gradle/JUnit suite: এই runtime-এ Gradle/Android SDK ও Maven dependency network access নেই, তাই এখনো চালানো যায়নি। Android CI workflow-তে dependency ও JUnit tests যুক্ত আছে; CI run পাস না হওয়া পর্যন্ত Android build verified নয়।

## যা এখনো বাকি

- Bouncy Castle LTS 2.73.14 exact artifact সহ বাস্তব Gradle build ও Android unit tests; local checks currently use system Bouncy Castle 1.80.
- Android app-এর bootstrap/recovery HTTP client flow সংযুক্ত করা।
- Recovery envelope download/decrypt UI, recovery-kit encoding ও checksum।
- PostgreSQL-এ recovery envelope persistence API integration এবং live database tests।
- OpenMLS Rust/Android ABI proof-of-concept; Rust/Cargo/NDK এই environment-এ নেই।
- দুইটি physical Android device-এ end-to-end recovery interoperability tests।

## নিরাপত্তা সীমা

এটি Root Signing Adapter; এটি E2EE Messaging নয়। কোনো chat message এখনো এই adapter দিয়ে encrypt করা হয় না। Root Seed Java/ART process memory-তে আসার সময় সম্পূর্ণ zeroization নিশ্চিত করা সম্ভব নয়; adapter কাজের পর best-effort wipe করে। Production-এর আগে Bouncy Castle version pin/checksum, app integration, memory lifetime এবং independent security review প্রয়োজন।


### HKDF provider hardening (same delivery)

Recovery Envelope v1-এর HKDF-SHA-256 Extract/Expand helper-টি নিজস্ব HMAC loop থেকে Bouncy Castle LTS-এর public `HKDFBytesGenerator`-এ স্থানান্তর করা হয়েছে। AES-256-GCM, AAD, salt/nonce sizes, envelope binary format এবং HKDF `info` string অপরিবর্তিত। RFC 5869 A.1 vector-এর পাশাপাশি একটি deterministic v1 golden ciphertext fixture যোগ করা হয়েছে, যাতে provider বদলালেও পুরোনো envelope decrypt করার byte-level compatibility যাচাই থাকে। স্থানীয় smoke run-এ সিস্টেমের Bouncy Castle 1.80 ব্যবহার হয়েছে; Gradle CI-তে pin করা 2.73.14 resolve ও যাচাই হওয়া এখনো বাকি।


## এই delivery-তে অতিরিক্ত cryptographic hardening

- Recovery Envelope v1-এর HKDF-SHA-256 helper নিজস্ব HMAC loop থেকে Bouncy Castle LTS-এর public `HKDFBytesGenerator`-এ সরানো হয়েছে।
- AES-256-GCM, AAD, salt/nonce sizes, HKDF `info` string এবং envelope v1 binary format অপরিবর্তিত।
- RFC 5869 vector-এর পাশাপাশি fixed v1 golden ciphertext fixture যোগ হয়েছে; provider বদলালেও পুরোনো envelope-এর byte-level compatibility যাচাই হয়।
- Tink-এর `subtle` package application-facing stable API নয় বলে সেটি বাদ দেওয়া হয়েছে।
- Crypto self-test এখন ৫১টি local check পাস করে: envelope ৩২, payload/wire ৮, Ed25519 adapter ১১। এটি system Bouncy Castle 1.80 দিয়ে চালানো হয়েছে; project pin 2.73.14 CI-তে resolve হওয়া এবং Android build এখনো pending।

## পরবর্তী crypto-engine সিদ্ধান্ত

OpenMLS-কে একমাত্র candidate ধরে এগোব না। Official Bouncy Castle Java MLS API-ও দ্বিতীয় POC candidate হয়েছে। তবে `bcmls-jdk18on` ও বর্তমান `bcprov-lts8on:2.73.14` একই Android app-এ একসঙ্গে bundle করা যাবে না—দুই release family-এর package namespace overlap করে। তাই OpenMLS Rust/JNI এবং Bouncy Castle Java MLS-কে একই RFC 9420 test matrix-এ তুলনা করে, dependency/SBOM/security/Android compatibility review শেষে engine বাছাই হবে। Details: `E2EE_ENGINE_EVALUATION.md`।

## Recovery Kit format research

একটি ২৪-শব্দের BIP39 English phrase ৩২-byte raw recovery secret encode করতে পারে: ২৫৬-bit entropy + ৮-bit checksum। `kotlin-bip39` 1.0.9 একটি MIT-licensed Android/Kotlin candidate; তবে এখনো adopted dependency নয়। KEEL raw entropy `toEntropy()`-এর সমতুল্য decode ব্যবহার করবে, BIP39 PBKDF2 `toSeed()` নয়। Exact source, library maintenance, test vectors এবং Android compatibility review না হওয়া পর্যন্ত UI বা implementation claim নেই।


## Recovery UX / MLS research follow-on

এই delivery-র পরবর্তী design review-এ ২৪-শব্দের BIP39 phrase-কে Emergency Recovery Kit-এর candidate করা হয়েছে; এটি এখনো কোনো app dependency নয়। মূল ৩২-byte raw entropy-ই ফিরিয়ে আনতে হবে—BIP39 PBKDF2 `toSeed()` নয়। OpenMLS-এর পাশাপাশি Bouncy Castle Java MLS 1.87-কে দ্বিতীয় POC candidate হিসেবে evaluate করা হবে। BC Java MLS ও বর্তমান Bouncy Castle LTS 2.73.14 এক APK-তে একই সঙ্গে bundle করা যাবে না। সব বিস্তারিত `RECOVERY_KIT_CODEC_DESIGN.md` ও `E2EE_ENGINE_EVALUATION.md`-এ।
