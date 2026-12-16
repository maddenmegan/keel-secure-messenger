# KEEL — Milestone 08E: Recovery Kit Codec

## এই ধাপে কী যুক্ত হয়েছে

KEEL-এর ৩২-byte Emergency Recovery Secret-কে ২৪টি English BIP39 শব্দে দেখানো এবং ওই শব্দগুলো থেকে একই ৩২-byte secret পুনরুদ্ধারের Android source adapter যোগ হয়েছে। এটি বিদ্যমান Recovery Envelope-এর সঙ্গে কাজ করার জন্য তৈরি।

### মূল নিয়ম

- Secret তৈরি হয় `SecureRandom` দিয়ে।
- `cash.z.ecc.android:kotlin-bip39:1.0.9` দিয়ে BIP39 encoding/decoding হয়।
- ২৪টি lowercase English word ছাড়া অন্য input গ্রহণ করা হয় না।
- Restore-এর সময় word-list ও checksum যাচাই হয়।
- পুনরুদ্ধার হয় `toEntropy()` দিয়ে, ফলে মূল ৩২-byte Secret-ই ফেরত পাওয়া যায়।
- `toSeed()` ব্যবহার করা হয় না; সেটি আলাদা ৬৪-byte PBKDF2-derived value।
- শব্দগুলো `CharArray` আকারে রাখা হয়; input/temporary buffers best-effort clear করা হয়।
- setup session ওই Secret গোপনে ধরে রেখে encrypted Recovery Envelope তৈরি করতে পারে; UI-কে raw Secret দেওয়া হয় না।
- তিনটি random word position যাচাই না হওয়া পর্যন্ত `createEnvelope()` কাজ করবে না।

## যুক্ত হওয়া ফাইল

- `RecoveryKitCodec.kt`
- `RecoveryKitCodecTest.kt`
- Gradle version catalog-এ Kotlin BIP39 dependency pin
- `THIRD_PARTY_NOTICES.md`-এ MIT license notice

## Test coverage প্রস্তুত

- 256-bit all-zero BIP39 vector;
- exact 32-byte entropy round-trip;
- invalid checksum/word/count/order rejection;
- Recovery Kit → encrypted envelope → restored account bundle round-trip;
- তিনটি random word position ঠিকভাবে verify না হলে envelope তৈরি ঠেকানো;
- ভুল selected word দিলে verification fail এবং candidate buffer clear হওয়া;
- setup session close behaviour।

## যাচাইয়ের সীমা

এই execution environment-এ Gradle/Android SDK এবং Maven artifact download নেই। তাই নতুন external dependency দিয়ে Android JUnit tests বা APK build চালানো যায়নি। Wrapper source Kotlin compiler-এ API-contract stub-এর বিরুদ্ধে syntax/type-check হয়েছে; এটি actual dependency build-এর বিকল্প নয়। Existing standalone crypto self-tests ও backend tests আলাদাভাবে পাস করেছে।

পরবর্তী gate হলো external Android CI-তে dependency resolution, official vectors, unit tests, debug/release build ও API 26+ device testing।

## নিরাপত্তা সীমা

২৪টি শব্দ হারালে এবং সব trusted device হারালে পুরোনো encrypted data আর উদ্ধার করা সম্ভব নাও হতে পারে। শব্দগুলো কাউকে দেখানো, screenshot, cloud note বা clipboard-এ রাখা বিপজ্জনক। UI confirmation ও safe display এখনো তৈরি হয়নি—তাই এটি এখনো end-user feature নয়।
