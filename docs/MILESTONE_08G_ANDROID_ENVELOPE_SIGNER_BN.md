# KEEL — Milestone 08G: Android Recovery Envelope Signer

## এই ধাপে কী সম্পন্ন হয়েছে

Milestone 08F-এ Backend-এ Recovery Envelope upload/rotation ও restore-fetch API তৈরি হয়েছিল। কিন্তু Android থেকে সেই API-তে নিরাপদে envelope পাঠানোর জন্য Root Key Signature তৈরির সুনির্দিষ্ট wire-format adapter ছিল না। এবার সেটি যুক্ত হয়েছে।

### ১. Android-এ নতুন source adapter

- `RecoveryEnvelopeUploadPayload` exact compact KDF JSON bytes নির্ধারণ করে।
- Canonical UTF-8 signing payload তৈরি করে; line separator হলো LF, শেষে newline নেই।
- Account ID, key version, AES/KDF suite, salt, nonce এবং ciphertext-এর SHA-256 digest signature-এ bind হয়।
- `AccountRootEd25519.signRecoveryEnvelopeUploadV1()` recovery-only Root Seed দিয়ে Ed25519 signature তৈরি করে।
- `verifyRecoveryEnvelopeUploadV1()` local consistency test-এর জন্য রয়েছে।

### ২. Go ও Java একই wire-format ব্যবহার করছে

একটি স্থির cross-language golden vector তৈরি করেছি। একই account ID, version, salt, nonce, ciphertext ও RFC 8032 test seed দিয়ে Go backend এবং Java/Bouncy Castle একই canonical payload ও Ed25519 signature তৈরি/যাচাই করছে। এতে JSON formatting, newline, base64url ও ciphertext digest-এর mismatch ধরার regression guard যুক্ত হয়েছে।

### ৩. কেন এই Signature দরকার?

সাধারণ login session থাকলেই যেন কোনো compromised ফোন সার্ভারে ভুল Recovery Envelope বসিয়ে ব্যবহারকারীর জরুরি Recovery নষ্ট করতে না পারে। তাই envelope upload বা rotation-এর জন্য recovery-only Account Root Signing Seed-এর signature বাধ্যতামূলক। Root Seed প্রতিদিনের ফোনে কপি করা হয় না; ফলে envelope rotation-এ Recovery Kit বা আলাদা root-authorized ceremony প্রয়োজন হবে।

## পরীক্ষার ফলাফল

- Crypto envelope self-test: ৩২টি passed
- Canonical payload self-test: ৮টি passed
- Ed25519/root signer self-test: ২০টি passed
- মোট standalone crypto checks: **৬০টি passed**
- Go tests: passed
- Go race tests: passed
- Go vet: passed
- Backend build: passed
- API contract YAML parse: passed

## সীমাবদ্ধতা

- Standalone Java crypto test স্থানীয় Bouncy Castle 1.80 JAR দিয়ে হয়েছে; app-এর pinned Bouncy Castle LTS 2.73.14 artifact external CI-তে resolve ও test হওয়া বাকি।
- Android Gradle/JUnit build এবং বাস্তব ফোনে Keystore/Recovery পরীক্ষা হয়নি।
- Android API client, Compose UI এবং সম্পূর্ণ recovery orchestration এখনো যুক্ত হয়নি।
- PostgreSQL live integration এখনো verified নয়।
- এই কাজ message E2EE নয়; MLS implementation এখনো আলাদা POC পর্যায়ে।

তাই এটি Milestone 08-এর একটি source-level integration step, ব্যবহারকারীর জন্য চালু Recovery feature নয়।


## পরবর্তী integrity audit (08H)

Recovery Envelope upload-এর root signature আগে server যাচাই করলেও storage-এ ধরে রাখত না। নতুন device তাই restore-এর পরে নিজে থেকে signature যাচাই করতে পারত না। এখন signature Store model, Memory/File/PostgreSQL persistence এবং restore response-এ সংরক্ষিত/ফেরত দেওয়া হয়; restore করার আগে server-ও signature পুনরায় যাচাই করে। KDF metadata exact canonical bytes রাখতে Migration 006-এ JSONB থেকে BYTEA করা হয়েছে। Legacy unsigned envelope load করা যাবে, কিন্তু signed rotation না হওয়া পর্যন্ত restore endpoint সেটি ফেরত দেবে না।
