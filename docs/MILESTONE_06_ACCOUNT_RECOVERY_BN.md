# KEEL — Milestone 06: পুরোনো ফোন ছাড়াই নতুন ডিভাইস Recovery

## কী তৈরি হয়েছে

- `POST /v1/recovery/challenges`: username বা opaque account ID দিয়ে নতুন ডিভাইসের public signing key-কে bind করে ৫ মিনিট মেয়াদি recovery challenge তৈরি করে।
- `POST /v1/recovery/complete`: account identity private key দিয়ে challenge signature যাচাই করে নতুন ডিভাইস enrol করে এবং session দেয়।
- Recovery challenge একবারই ব্যবহার করা যায়।
- Challenge ID, device ID, device public key এবং random challenge bytes signature payload-এ domain-separated ভাবে বাঁধা।
- Recovery challenge, পুরোনো সব device revoke, নতুন device registration ও session issuance PostgreSQL implementation-এ একই transaction-এ সম্পন্ন হয়।
- File-backed development store-এ recovery challenge persist হয় এবং restart-এর পর recovery সম্পন্ন করা যায়।
- Existing/unknown username-এর recovery-start response shape একই রাখা হয়েছে; unknown username-এর dummy challenge persist করা হয় না।
- Expired এবং পুরোনো used recovery challenge database cleanup-এর অন্তর্ভুক্ত হয়েছে।

## কীভাবে কাজ করবে

১. নতুন ফোন নিজস্ব P-256 device-signing keypair তৈরি করবে।
২. ব্যবহারকারী username দিয়ে recovery challenge চাইবে।
৩. ব্যবহারকারী নিজের Recovery Key দিয়ে local recovery envelope খুলে account identity private key পুনরুদ্ধার করবে।
৪. নতুন ফোনের public key ও challenge-কে identity private key দিয়ে sign করবে।
৫. সার্ভার signature যাচাই করে নতুন ডিভাইস register এবং session তৈরি করবে।
৬. পুরোনো ফোন লাগবে না; প্রয়োজনে সেটিকে পরে revoke করা যাবে।

## পরীক্ষার ফলাফল

- HTTP end-to-end: পুরোনো ফোন ছাড়াই device enroll ও session create।
- নতুন device signing key দিয়ে পরবর্তী normal login সফল।
- ভুল identity private key reject।
- Challenge replay reject।
- Existing/unknown identifier-এর recovery-start response shape একই।
- File-backed store restart-এর পর recovery challenge ও enrolled device persist।
- SQL repository transaction: challenge consume + device insert + session insert; session insert failure হলে rollback।
- Go tests, race detector, go vet এবং OpenAPI YAML parse সফল।
- একই recovery challenge দিয়ে parallel completion test-এ একটিই request সফল হয়; race detector-সহ পুনরাবৃত্ত পরীক্ষা পাস।
- `recovery_challenges` field ছাড়া legacy file snapshot লোড হওয়ার backward-compatibility test পাস।
- Backend API executable build সফল; এটি host binary, Android APK নয়।

## এখনো অসম্পূর্ণ

- Android client recovery envelope তৈরি/খোলা।
- Recovery Key-এর entropy/format, backup, rotation এবং emergency recovery kit।
- Verified phone number দিয়ে identifier lookup।
- PostgreSQL driver ও live PostgreSQL server-এর integration test।
- Cloud Archive restore, E2EE ও independent security audit।

**গুরুত্বপূর্ণ:** এটি server-side recovery enrollment foundation; এখনো ব্যবহারকারীর জন্য সম্পূর্ণ account+chat-history restore feature নয়। Recovery Key এবং সব trusted device হারিয়ে গেলে zero-knowledge নীতির কারণে server account identity private key উদ্ধার করতে পারবে না।
