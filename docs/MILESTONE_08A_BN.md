# KEEL — Milestone 08A: Cryptographic Key Foundation (ঐতিহাসিক বাংলা রিপোর্ট)

> এটি 08A delivery-র সময়কার অবস্থা-ছবি। পরবর্তী 08B/08C পরিবর্তন, নতুন dependency ও সর্বশেষ পরীক্ষার ফলের জন্য `MILESTONE_08C_ANDROID_ROOT_SIGNER_BN.md` এবং `ROOT_RECOVERY_ANDROID_ADAPTER.md` দেখুন।

**অবস্থা:** Recovery-only Account Key Bundle, Emergency Recovery Envelope এবং per-device Archive Key storage-এর source implementation তৈরি। E2EE এখনো চালু হয়নি; এটি Milestone 08-এর প্রথম sub-step, সম্পূর্ণ Milestone 08 নয়।

## এবার কী তৈরি হয়েছে?

১. **Recovery-only Account Key Bundle:** দুটি আলাদা ৩২-বাইট secret—Account Root Signing Seed এবং Archive Root Key। Root Signing Seed জরুরি account recovery authority; এটি প্রতিটি ফোনে কপি করা হবে না। Archive Root Key Personal Archive-এর ভবিষ্যৎ encryption-এর জন্য।

২. **Emergency Recovery Envelope:** ৩২-বাইট random Emergency Recovery Secret দিয়ে HKDF-SHA-256 এবং AES-256-GCM ব্যবহার করে পুরো recovery bundle encrypt করা হয়। সার্ভারে যাবে কেবল salt, nonce, version ও ciphertext। Recovery Secret সার্ভারে পাঠানো হবে না।

৩. **Per-device local protection:** প্রতিটি Android ডিভাইসে শুধু Archive Root Key স্থানীয়ভাবে রাখা হবে। সেটি ওই ডিভাইসের non-exportable Android Keystore AES key দিয়ে encrypt হয়ে `noBackupFilesDir`-এ থাকবে। Account Root Signing Seed সাধারণ ফোনে স্থায়ীভাবে রাখা হবে না।

৪. **Trusted-device linking:** ভবিষ্যতে পুরোনো trusted device তার device-scoped authority দিয়ে নতুন device অনুমোদন করবে এবং Archive Root Key-কে নতুন ডিভাইসের public key-এর জন্য recipient-bound envelope-এ পাঠাবে। Root Signing Seed বা পুরোনো device private key কপি করা হবে না। এই transfer flow এখনো implement হয়নি।

৫. **Data-loss guard:** local encrypted Archive Key file থাকলেও তার Keystore wrapping key হারিয়ে গেলে অ্যাপ নতুন key বানিয়ে পুরোনো file overwrite করবে না। পুরোনো envelope authenticate না হলে key replacement বন্ধ থাকবে।

৬. **Regression checks:** Recovery Envelope-এ plaintext root seed/archive key/recovery secret নেই, ভুল secret বা tampering হলে decrypt ব্যর্থ হয়, account/device/key-version binding ঠিক আছে, fresh randomness আছে এবং defensive-copy নিয়ম ঠিক আছে—এসব যাচাই করা হয়েছে। Device envelope-এ plaintext Archive Root Key বা Account Root Signing Seed ঢুকে যায় না, ভুল device wrapping key ও ভুল key-version প্রত্যাখ্যাত হয়, এবং recovery envelope-এর নির্দিষ্ট দৈর্ঘ্য বজায় থাকে—এসবও পরীক্ষা করা হয়েছে।

## পরীক্ষার ফলাফল

- JDK-only crypto regression test: **৩১টি check পাস**।
- HKDF-এর RFC 5869 A.1 test vector পাস।
- Go unit/race tests, vet ও API build পাস।
- Kotlin local key-store source minimal Android API stubs দিয়ে syntax/type pass করেছে।

## এখনো যা হয়নি

- Android Studio/SDK দিয়ে পূর্ণ Gradle build ও APK পরীক্ষা।
- বাস্তব ফোনে Android Keystore hardware-backed পরীক্ষা।
- Recovery Kit-এর ব্যবহারযোগ্য mnemonic/printable UI ও recovery UX।
- Root Signing Seed থেকে vetted Ed25519 public/private key operation।
- Backend-এ Account Root Public Key, Recovery Envelope ও root-signed device delegation API।
- Trusted-device public-key transfer-এর বাস্তব implementation।
- OpenMLS বা অন্য vetted E2EE engine integration।
- প্রকৃত encrypted chat, historical archive restore ও independent cryptographic audit।

আগের Recovery API prototype পুরোনো per-install P-256 key-এর ওপর নির্ভর করে; সব ফোন হারানোর ক্ষেত্রে সেটি একাই যথেষ্ট নয়। নতুন Recovery-only Account Root Signing Seed ভিত্তিক server protocol দিয়ে সেটি প্রতিস্থাপন করতে হবে।

## পরের কাজ

প্রথমে OpenMLS-এর সঠিক প্রকাশিত version, checksum, dependency ও Android ABI যাচাই করে native POC তৈরি। পাশাপাশি Milestone 07-এর live PostgreSQL CI/integration run সম্পন্ন করতে হবে। এরপর backend root/delegation API ও client recovery flow যুক্ত হবে। এসব যাচাই ছাড়া Production E2EE বা সম্পূর্ণ Account Recovery দাবি করা হবে না।
