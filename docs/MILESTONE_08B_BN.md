# KEEL — Milestone 08B: Root-authorized Account Recovery API (বাংলা রিপোর্ট)

**অবস্থা:** Backend source implementation ও automated tests সম্পন্ন। এটি পুরো Milestone 08 নয় এবং client-side recovery/E2EE চালু করেনি।

## কেন এই ধাপ প্রয়োজন ছিল

আগের Recovery API প্রথম ডিভাইসের per-install P-256 identity key দিয়ে নতুন ডিভাইস অনুমোদন করত। কিন্তু ব্যবহারকারীর সব পুরোনো ডিভাইস হারিয়ে গেলে সেই private key-ও হারিয়ে যেতে পারে। Milestone 08A-তে আলাদা ৩২-বাইট Account Root Signing Seed রাখা হয়েছে, যা Emergency Recovery Envelope থেকে কেবল ক্লায়েন্টে পুনরুদ্ধার করার কথা। এই ধাপে সেই Root Key-এর public অংশকে backend account-এর সঙ্গে যুক্ত করে recovery proof যাচাইয়ের পথ তৈরি করা হয়েছে।

## কী যুক্ত হয়েছে

১. Account model-এ ঐচ্ছিক raw 32-byte Ed25519 `RootSigningPublicKey`। পুরোনো account-এর জন্য field nullable/empty রাখা হয়েছে।

২. Bootstrap-এ `account_root_signing_public_key` পাঠালে প্রথম device-এর P-256 identity key দিয়ে V2 domain-separated bootstrap payload sign করতে হয়। ফলে root public key-টি bootstrap signature-এর বাইরে বদলে দেওয়া যায় না।

৩. PostgreSQL migration `005_account_root_signing_key.sql` `accounts.root_signing_public_key` কলাম যোগ করে এবং key length 32 byte বাধ্যতামূলক করে; পুরোনো account `NULL` রাখতে পারে।

৪. Memory, development File Store ও PostgreSQL repository-তে root public key read/persist support যুক্ত হয়েছে। Snapshot পুরোনো ফরম্যাট থেকে পড়া যায়; নতুন field থাকলে 32 byte যাচাই হয়।

৫. `POST /v2/recovery/challenges` নতুন ডিভাইসের ID ও P-256 signing public key-কে একটি 5-minute, single-use challenge-এর সঙ্গে bind করে। Unknown/legacy account একই response shape পায়; root key না থাকলে challenge persist হয় না।

৬. `POST /v2/recovery/complete` account root-এর Ed25519 signature যাচাই করে; তারপর existing atomic store transaction challenge consume, পুরোনো device revoke, নতুন device enroll ও session create করে। Signature account ID, challenge ID, new device ID, device public key ও nonce—সবকিছুর সঙ্গে bind করা।

৭. Root-enrolled account-এর জন্য V1 per-install-key recovery downgrade block করা হয়েছে। Legacy V1 path শুধু root key ছাড়া পুরোনো development account-এর জন্য থাকে।

## পরীক্ষার ফলাফল

- `go test ./...` — পাস।
- `go test -race ./...` — পাস।
- `go vet ./...` — পাস।
- Backend executable build — পাস।
- Root key bootstrap binding, correct/wrong Ed25519 recovery signature, old-device revocation, new-device login, challenge replay, legacy account generic response এবং V1 downgrade prevention — automated HTTP tests পাস।
- Development file store restart test-এ root public key persistence ও defensive-copy test পাস।
- PostgreSQL repository root key query-এর scripted SQL test ও migration parse test পাস।

**যা চালানো হয়নি:** Live PostgreSQL 18 integration test, Android recovery flow, native Android Ed25519 seed derivation, physical-device Keystore test, MLS/E2EE message encryption।

## বর্তমান সীমা

নতুন Android client এখনো Recovery Envelope খুলে Account Root Signing Seed বের করে Ed25519 signature তৈরি করে API-তে পাঠায় না। Root-key enrollment শুধু নতুন bootstrap request field-এর server support; বর্তমান Android app এই protocol implement করেনি। Recovery envelope-এর PostgreSQL table/API wiring এবং root-key version/rotation ceremony-ও বাকি।

সুতরাং এটি **Root-authorized Recovery Server Foundation**, সম্পূর্ণ usable Account Recovery নয়।

## পরবর্তী ধাপ

- Vetted native crypto adapter বেছে Android-এ Ed25519 public-key derivation ও signing proof-of-concept।
- OpenMLS-এর exact release/source/checksum/MSRV/Android ABI যাচাই ও native build proof-of-concept।
- Recovery envelope API ও PostgreSQL integration।
- তারপর local device approval এবং key transfer UX।
