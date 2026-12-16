# KEEL — Milestone 07D: PostgreSQL CI readiness ও GitHub supply-chain hardening

তারিখ: ১০ ডিসেম্বর ২০২৬

## এই ধাপে কী সংশোধন করা হয়েছে

সর্বশেষ Durable Witness source package (08J) এবং পরবর্তী PostgreSQL integrity package (07C)-এর মধ্যে source-lineage drift পাওয়া যায়। 08J-এর backend workflow-তে 07C-তে যোগ হওয়া সম্পূর্ণ HTTP Recovery lifecycle integration test ও সব package-এ PostgreSQL race test ছিল না। একইভাবে 07C-এর migration-ledger hardening 08J source-এ অনুপস্থিত ছিল।

এই ধাপে 07C-এর যাচাইকৃত backend পরিবর্তনগুলো 08J-এর Witness ও cryptographic source-এর সঙ্গে একীভূত করা হয়েছে:

- HTTP-level PostgreSQL recovery lifecycle integration test পুনরায় যুক্ত।
- Concurrent recovery-envelope rotation test: একই next-version proposal-এ ঠিক একটি writer সফল হতে হবে।
- Concurrent challenge-consumption test: একই challenge-এ ঠিক একটি consumer সফল হতে হবে।
- Migration runner এখন database-এর সম্পূর্ণ applied migration ledger পড়ে।
- Applied migration binary থেকে বাদ পড়লে, নাম/checksum বদলালে বা migration history gap থাকলে startup fail-closed হয়।
- PostgreSQL CI race test এখন সব package-এ চলে, HTTP Recovery lifecycle-সহ।

## GitHub Actions supply-chain hardening

তিনটি workflow-এর সব external `uses:` reference full 40-character commit SHA-তে pin করা হয়েছে। Release version comments শুধু মানুষের পড়ার সুবিধার জন্য রাখা হয়েছে।

- checkout v7.0.1
- setup-go v7.1.0
- setup-java v6.2.0
- android-actions/setup-android v4.0.4
- gradle/actions/setup-gradle v6.4.1
- upload-artifact v7.0.2

Gradle setup action v6-এর default enhanced cache proprietary provider ব্যবহার করে। KEEL-এর open-source নীতির সঙ্গে সামঞ্জস্য রাখতে `cache-provider: basic` নির্বাচন করা হয়েছে।

`tools/check-actions-pinned.sh` সব workflow file-এ direct action reference full SHA-তে pin করা আছে কি না যাচাই করে। এটি `tools/verify-local.sh`-এর অংশ।

Workflow-গুলোতে manual `workflow_dispatch`, per-branch concurrency control এবং ২০ মিনিটের job timeout যোগ হয়েছে।

## Toolchain compatibility সিদ্ধান্ত

Android build-এর বর্তমান জুটি AGP 9.5.3 + Gradle 9.6.0 রাখা হয়েছে। Android-এর compatibility table-এ AGP 9.5-এর minimum Gradle 9.6.0; Kotlin 2.5.0-ও Gradle 9.6-এর সঙ্গে সামঞ্জস্যপূর্ণ। AGP 9.6.0-তে upgrade করলে minimum Gradle 9.8.2 লাগবে, তাই বাস্তব Android CI build ছাড়া একসঙ্গে toolchain upgrade করা হয়নি।

## GitHub সংযোগের যাচাই

GitHub connector `maddenmegan` account-এ authenticated। বর্তমানে connector-এ দেখা যায় এমন সাতটি owned repository সবই LuminaGallery নাম-পরিবারের। KEEL/secure-messenger নামে কোনো repository owner, collaborator বা organization-member তালিকায় পাওয়া যায়নি। GitHub App installations তালিকাও খালি। কোনো LuminaGallery repository-তে KEEL-এর কোড লেখা হয়নি।

ফলে GitHub Actions Pin Check app প্রকৃত KEEL workflow-এ চালানো যায়নি: তার জন্য public KEEL repository দরকার। স্থানীয় SHA pin guard চালানো হয়েছে। dedicated repository যুক্ত হলে প্রতিটি workflow GitHub Actions Pin Check দিয়ে যাচাই করতে হবে এবং CI run/job logs পরীক্ষা করতে হবে।

## স্থানীয় যাচাইয়ের ফলাফল

`tools/verify-local.sh` সর্বশেষ source-এ সম্পূর্ণ সফল হয়েছে:

- Go unit tests: সব package পাস।
- Go race detector: সব package পাস।
- `go vet`: পাস।
- Development API build: পাস।
- Cryptographic self-tests: 32 Recovery/Device Envelope + 8 Root Recovery Payload + 20 Bouncy Castle signer = 60 checks পাস।
- GitHub Actions full-SHA pin audit: ৩টি workflow file পাস।
- Workflow YAML syntax: ৩টি workflow file পাস।

## যা এখনো পাস হয়নি / চালানো যায়নি

- `go test -tags postgres`: `github.com/lib/pq v1.12.3` download-এর সময় `proxy.golang.org` DNS connection refused; ফলে আসল driver-সহ build/test হয়নি।
- PostgreSQL 18.7 live migrations, HTTP recovery lifecycle, concurrency ও restart tests: কোনো local PostgreSQL/Docker নেই এবং GitHub-এ KEEL repository নেই বলে Actions run হয়নি।
- Android Gradle build, pinned Maven artifacts এবং বাস্তব Android Keystore test: এখনো হয়নি।
- GitHub Actions Pin Check app: public KEEL repository না থাকায় চালানো হয়নি।

এই কারণে Milestone 07 এখনো **Live Verified নয়**। এই milestone শুধু source reconciliation ও CI-readiness সম্পন্ন করেছে।

## পরবর্তী ধাপ

1. একটি dedicated KEEL GitHub repository যুক্ত করতে হবে; unrelated LuminaGallery repository ব্যবহার করা হবে না।
2. Source ও workflows push করে Backend checks workflow চালাতে হবে।
3. PostgreSQL 18.7 job green হতে হবে; failing job logs পড়ে fix করতে হবে।
4. GitHub Actions Pin Check public repo-তে সব workflow-এ চালাতে হবে।
5. Live PostgreSQL verification পাস হলে Milestone 07 complete ধরা যাবে।
6. তারপর Milestone 08-এর Android cryptographic proof-of-concept ও MLS E2EE কাজ এগোবে।

## Master roadmap অপরিবর্তিত

- Milestone 07 — Real PostgreSQL Integration.
- Milestone 08 — Cryptographic Foundation (E2EE, Root Key Management, Recovery Key, client-side encryption).
- Milestone 09 — Cloud Archive Engine (real cloud storage, resumable upload, replicas, restore).
- Milestone 10 — Android Integration (real login, chat, device recovery, cloud archive).
