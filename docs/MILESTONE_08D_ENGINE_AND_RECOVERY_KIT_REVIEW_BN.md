# KEEL — Milestone 08D: Cryptographic engine and Recovery Kit review

তারিখ: ৯ ডিসেম্বর ২০২৬

অবস্থা: **Architecture/research decision review সম্পন্ন; কোনো নতুন MLS engine বা mnemonic codec production dependency হিসেবে যুক্ত হয়নি।** Milestone 08 এখনও অসম্পূর্ণ।

## ১. কেন এই ধাপটি প্রয়োজন

KEEL-এর সবচেয়ে সংবেদনশীল কাজ হচ্ছে E2EE engine নির্বাচন এবং এমন Account Recovery ব্যবস্থা তৈরি করা, যাতে ব্যবহারকারী প্রতিদিন বাড়তি ধাপ ছাড়াই সাইন-ইন করতে পারেন, কিন্তু সব Trusted Device হারালেও Emergency Recovery Kit দিয়ে নিজের encrypted data ফেরত পেতে পারেন। ভুল library বা ভুল mnemonic conversion পরবর্তীতে ব্যবহারকারীর সব তথ্য স্থায়ীভাবে inaccessible করে দিতে পারে। তাই dependency pin করার আগে architecture, licence, API, release family, persistence এবং test vectors যাচাই করা হয়েছে।

## ২. MLS-এর দুইটি POC candidate

আগে OpenMLS-কে প্রথম Android POC candidate ধরা হয়েছিল। এখন Bouncy Castle Java MLS-ও দ্বিতীয় candidate হয়েছে। দুইটিই একই RFC 9420 test matrix-এ যাচাই না করে বাছাই করা হবে না।

### OpenMLS Rust/JNI

সুবিধা: permissive MIT licence, Rust implementation, pluggable crypto/storage provider এবং MLS group model। ঝুঁকি: stable published crate ও upstream changelog/tag-এর version discrepancy reconcile করতে হবে; Android target upstream-এ নিয়মিত tested নয়; Rust/Cargo/NDK integration, ABI, JNI, encrypted transactional storage ও async cancellation semantics পরীক্ষা জরুরি।

### Bouncy Castle Java MLS

সুবিধা: official Java MLS API-তে protocol state, KeyPackage/Welcome/Commit/ApplicationData codecs, ciphersuite, HPKE, HKDF ও AEAD abstraction রয়েছে; Java POC-তে Rust/JNI দরকার নাও হতে পারে। ঝুঁকি: 1.87 standard release family-র `bcmls-jdk18on` artifact বর্তমান `bcprov-lts8on:2.73.14` family-র সঙ্গে একই `org.bouncycastle` namespace ব্যবহার করে। একই APK-তে দুই family যোগ করলে duplicate class/compatibility সমস্যা হতে পারে। BC Java MLS বাছাই করা হলে সব BC dependency এক সামঞ্জস্যপূর্ণ release family-তে স্থানান্তরের পূর্ণ review লাগবে।

BC Java 1.87-এর draft post-quantum MLS suites private-use code point ব্যবহার করে; এগুলো public interoperability suite নয় এবং এখন enable করা হবে না। POC-এর প্রথম suite হবে RFC 9420-এর mandatory classical suite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, যদি chosen implementation release-এ সমর্থিত হয়।

CVE-2026-17507-সহ MLS parser/state security advisories-এর নির্দিষ্ট affected/fixed version review করতে হবে। সাম্প্রতিক release number স্বাধীন integration audit-এর বিকল্প নয়।

### একই acceptance matrix

1. Exact release/tag/checksum ও SBOM।
2. Android minSdk 26 build, D8/R8, arm64 এবং সম্ভব হলে দ্বিতীয় ABI।
3. দুইটি independent device-এ authenticated MLS 1:1 session।
4. Backend-এ ciphertext ও public protocol metadata ছাড়া plaintext নেই।
5. Replay/reorder/wrong-recipient/corrupt message rejection।
6. Atomic encrypted state persistence; process death/reboot/crash/corruption tests।
7. Device add/remove commit এবং সব group-এ membership update।
8. RFC/upstream test vectors এবং cross-implementation interoperability।
9. Licence, SBOM, advisories, upgrade policy ও independent review।

## ৩. Emergency Recovery Kit — ব্যবহারযোগ্য প্রস্তাব

একটি ৩২-byte/২৫৬-bit CSPRNG Recovery Secret BIP39-এ ২৪টি English word-এ দেখানো যেতে পারে। BIP39 ২৫৬-bit entropy-র সঙ্গে ৮-bit checksum যোগ করে ২৬৪ bits তৈরি করে; ১১-bit ভাগে ২৪টি word index হয়।

Candidate library: `cash.z.ecc.android:kotlin-bip39:1.0.9` (MIT)। এটি Android/Kotlin/Java API, CharArray usage ও raw entropy decode দেয় বলে সম্ভাব্য উপযুক্ত। তবে source, wordlist hash, test vectors, dependency/license tree, maintenance এবং minSdk 26 compatibility পাস না করা পর্যন্ত dependency নয়।

**গুরুত্বপূর্ণ:** KEEL-কে exact ৩২-byte entropy ফিরিয়ে আনতে হবে। BIP39-এর PBKDF2 `toSeed()` আলাদা ৬৪-byte seed তৈরি করে; এই recovery-envelope design-এ সেটি ব্যবহার করা যাবে না।

### UX সিদ্ধান্ত

- সাধারণ Login-এ Recovery phrase কখনো চাওয়া হবে না।
- Trusted Device থাকলে সেটিই নতুন ডিভাইস অনুমোদন করবে; user phrase লিখবেন না।
- সব trusted device হারালে Emergency Recovery Kit ব্যবহার হবে।
- Basic chat-এর শুরুতে setup defer করা যাবে, তবে user-কে জানাতে হবে emergency recovery configured নয়।
- Long-term Personal Archive/history restore চালু করার আগে Emergency Recovery Kit অথবা independently-reviewed alternative recovery method বাধ্যতামূলক করার সুপারিশ করছি। নইলে cloud-এ encrypted data থাকবে, কিন্তু সব device হারালে user সেটি আর পড়তে পারবেন না।
- Setup-এ phrase একবার দেখানো, কয়েকটি random word position confirm, offline storage guidance, `CharArray`/mutable buffer, no clipboard/log/analytics, best-effort memory clearing।
- Phrase কখনো server-এ পাঠানো হবে না। Recovery envelope local-এ decrypt করে root signature তৈরি হবে।

## ৪. এই ধাপে কী করা হয়নি

- কোনো MLS library app-এ যোগ হয়নি।
- কোনো chat message E2EE করা হয়নি।
- BIP39 dependency বা wordlist যোগ হয়নি।
- 24-word Recovery Kit UI/API তৈরি হয়নি।
- Android Gradle build / physical-device test হয়নি।
- PostgreSQL live integration এখনও external CI run-এর অপেক্ষায়।

## ৫. পরবর্তী implementation order

1. CI-তে exact Bouncy Castle LTS 2.73.14 artefact resolve, checksum/dependency verification এবং Android build।
2. OpenMLS Rust/JNI ও Bouncy Castle Java MLS—দুইটি minimal POC, একই RFC suite/test matrix-এ তুলনা।
3. BIP39 source/wordlist/test-vector review; পাস করলে raw-entropy `toEntropy()`-only recovery adapter যোগ করা।
4. Android Recovery Envelope create/open/rotate lifecycle ও root-authorized V2 API integration।
5. Live PostgreSQL CI pass, then MLS two-device interop।

শেষ সিদ্ধান্ত: **নিরাপদ key custody আগে, interoperable E2EE পরে, তারপর cloud history restore।** কোনো incomplete screen-কে working security feature বলা হবে না।
