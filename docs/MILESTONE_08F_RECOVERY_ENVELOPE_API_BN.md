# KEEL — Milestone 08F: Recovery Envelope API

## এই ধাপে কী তৈরি হয়েছে

Recovery Kit-এর ২৪টি শব্দ থেকে যে ৩২-byte Recovery Secret ফিরে পাওয়া যায়, তা দিয়ে Android-এ Recovery Envelope খুলতে হবে। সেই encrypted envelope সার্ভারে রাখা ও নতুন ফোনে ফেরত পাওয়ার ব্যবস্থা আগে API-তে ছিল না। এবার সেই ফাঁক পূরণের backend implementation যোগ করা হয়েছে।

### ১. Envelope upload ও rotation

- `PUT /v2/recovery/envelope` authenticated endpoint যোগ হয়েছে।
- কেবল AES-256-GCM + HKDF-SHA-256-এর নির্ধারিত v1 format গ্রহণ করে।
- Salt ৩২ byte, nonce ১২ byte, ciphertext+tag ৮৯ byte—সব দৈর্ঘ্য যাচাই হয়।
- key version ১ থেকে শুরু হয়; পরবর্তী প্রতিটি সংস্করণ আগেরটির ঠিক পরের সংখ্যা হতে হবে।
- পুরোনো active envelope একই transaction-এ retired হয়, নতুনটি active হয়।
- Memory, development file store এবং PostgreSQL repository interface-এ একই lifecycle নিয়ম যুক্ত হয়েছে।

### ২. Root signature বাধ্যতামূলক

শুধু login session থাকলেই envelope বদলানো যায় না। Account Root Signing Seed দিয়ে নতুন envelope-এর metadata ও ciphertext digest-এ Ed25519 signature দিতে হবে। ফলে কোনো compromised সাধারণ device session ইচ্ছামতো recovery envelope বদলে দিতে পারবে না।

এখানে গুরুত্বপূর্ণ UX সিদ্ধান্ত: Root Seed প্রতিটি ফোনে রাখা হয় না। তাই Recovery Envelope rotate করতে হলে Recovery Kit বা আলাদা root-authorized recovery ceremony প্রয়োজন হবে। প্রতিদিনের login বা chat-এ Recovery Kit লাগবে না।

### ৩. নতুন ফোনে encrypted envelope ফেরত আনা

`POST /v2/recovery/envelope/restore` route যোগ হয়েছে। এটি নতুন ফোনে শুরু করা live recovery challenge-এর ID এবং আসল ৩২-byte challenge value চায়। challenge সঠিক, মেয়াদোত্তীর্ণ নয় এবং আগে ব্যবহার হয়নি—এগুলো যাচাই করে শুধু encrypted envelope ফেরত দেয়।

Recovery Secret, Root Seed বা plaintext key bundle সার্ভারে যায় না। Recovery সম্পন্ন হলে challenge ব্যবহৃত হয়ে যায় এবং একই challenge দিয়ে আবার envelope নেওয়া যায় না।

## পরীক্ষা

নতুন পরীক্ষায় রয়েছে:

- Memory store-এ envelope save, rotation, version-gap reject এবং defensive copy।
- File store restart-এর পর active envelope টিকে থাকা।
- SQL transaction, row lock, version progression ও active envelope query-র scripted tests।
- HTTP-তে signed upload, rotation, tampered metadata rejection, malformed ciphertext rejection, valid challenge দিয়ে restore এবং challenge consume হওয়ার পর restore rejection।
- PostgreSQL 18-এর জন্য tagged real integration test: save, read, rotate, duplicate version rejection।

## সীমাবদ্ধতা

- এই পরিবেশে PostgreSQL server/Docker নেই; তাই real PostgreSQL tagged integration test এখনো চালানো হয়নি। CI workflow-তে এই test যুক্ত আছে, তবে সফল CI run না পাওয়া পর্যন্ত live integration verified বলা যাবে না।
- Android থেকে envelope upload, restore ও Ed25519 signature তৈরির UI/API wiring এখনো হয়নি।
- Recovery Envelope-এর client-side AEAD decryption-ই চূড়ান্ত সত্যতা যাচাই করবে; সার্ভার কেবল root signature যাচাই করে ciphertext রাখে।
- Root key rotation, production rate limiting, live deployment ও independent security audit বাকি।

এই ধাপটি Milestone 08-এর একটি sub-milestone; E2EE বা সম্পূর্ণ account recovery এখনো চালু হয়নি।


## পরবর্তী সংযোগ: Milestone 08G

Android source-এ এখন `RecoveryEnvelopeUploadPayload` এবং `AccountRootEd25519.signRecoveryEnvelopeUploadV1()` যুক্ত হয়েছে। Go backend ও Java/Bouncy Castle self-test একটি shared deterministic payload/signature vector দিয়ে canonical byte contract যাচাই করে। তবে HTTP client ও Compose UI এখনো এই method-গুলো ব্যবহার করে API call করে না। বিস্তারিত: `RECOVERY_ENVELOPE_ANDROID_SIGNER.md` এবং `MILESTONE_08G_ANDROID_ENVELOPE_SIGNER_BN.md`।
