# KEEL — Milestone 08J: Recovery Witness-এর Durable File Log

## এই ধাপে কী করা হয়েছে

Milestone 08I-তে Recovery Witness-এর মূল cryptographic logic ছিল Memory-based। অর্থাৎ সার্ভার restart হলে নিবন্ধিত Account Root Key এবং সর্বশেষ Recovery Envelope version হারিয়ে যেত। এবার সেই একই logic-এর জন্য একটি সীমিত, local development-grade persistent log তৈরি হয়েছে।

নতুন implementation:

`backend/internal/recoverywitness/file.go`

## কীভাবে কাজ করে

প্রতিটি Root Key registration এবং Envelope version append-only event হিসেবে ফাইলে সংরক্ষণ করা হয়। প্রতিটি record-এ থাকে:

- monotonically increasing sequence number;
- আগের record-এর hash;
- event type ও account ID;
- Account Root Public Key অথবা canonical Recovery Envelope payload;
- Root signature;
- Witness-এর নিজস্ব Ed25519 event signature।

Record-গুলো SHA-256 hash chain দিয়ে যুক্ত। ফলে কেউ ফাইলের একটি record বদলে শুধু SHA-256 checksum আবার বানালেই সেটি গ্রহণ হবে না—Witness-এর Ed25519 event signature-ও যাচাই করা হয়।

প্রতিটি গ্রহণযোগ্য event disk-এ append এবং `fsync` হওয়ার পরেই in-memory state পরিবর্তন হয়। Write বা `fsync` ব্যর্থ হলে বর্তমান instance fail-stop/poisoned হয়ে যায়; অপারেটরকে বন্ধ করে আবার খুলতে হবে।

## Crash recovery

শেষ record লেখার সময় process বন্ধ হয়ে partial frame থাকলে startup-এ সর্বশেষ সম্পূর্ণ যাচাইকৃত record পর্যন্ত truncate করা হয়। কিন্তু কোনো সম্পূর্ণ record-এর checksum, event signature, sequence বা hash chain ভুল হলে log fail-closed হয়—ভুল record বাদ দিয়ে সামনে এগোয় না।

## নতুন নিরাপত্তা পরীক্ষা

- Restart-এর পর root registration ও latest checkpoint অক্ষত থাকা।
- একই log দ্বিতীয় process দিয়ে খোলা প্রতিরোধ।
- `0700` directory এবং `0600` log/lock file permissions।
- Symlink path প্রত্যাখ্যান।
- Incomplete final frame recovery।
- কেউ SHA-256 checksum নতুন করে গণনা করলেও forged record signature প্রত্যাখ্যান।
- Concurrent identical append।
- Existing log অন্য Witness signing key দিয়ে খোলার চেষ্টা প্রত্যাখ্যান।
- Persisted log-এ Witness বা Account Root private-key-এর raw bytes না থাকা।
- Close-এর পর operation প্রত্যাখ্যান এবং in-memory signing-key byte slice best-effort clear।

## গুরুত্বপূর্ণ সীমাবদ্ধতা

এটি **Production Anti-Rollback Protection নয়**। এটি শুধু restart persistence ও local tamper-evidence উন্নত করে। একই মেশিনের administrator সম্পূর্ণ পুরোনো signed log restore করলে সেটি একা ঠেকাতে পারে না।

এখনো নেই:

- আলাদা host ও administration domain-এ deployed Witness service;
- dedicated PostgreSQL Witness datastore;
- KMS/HSM signing key;
- authenticated account-root registration endpoint;
- Merkle inclusion/consistency proof এবং signed tree head;
- external checkpoint anchoring / gossip;
- Android-এর direct-to-Witness verification client;
- independent security audit।

তাই এই milestone-কে durable development proof-of-concept হিসেবে গণ্য করতে হবে, production feature হিসেবে নয়।

## পরীক্ষার নির্দেশনা

```sh
cd backend
go test ./internal/recoverywitness
go test -race ./internal/recoverywitness
```

এই ধাপে Recovery Witness package-এর ১৫টি FileWitness test এবং ৮টি MemoryWitness test পাস করেছে; combined statement coverage ৭৩.৮%। পুরো repository-র Go test, race test, vet, development API build এবং ৬০টি cryptographic self-test `tools/verify-local.sh` দিয়ে পাস করেছে। Live PostgreSQL, Android Gradle/device, MLS interoperability ও production Witness deployment পরীক্ষা এই পরিবেশে করা যায়নি।
