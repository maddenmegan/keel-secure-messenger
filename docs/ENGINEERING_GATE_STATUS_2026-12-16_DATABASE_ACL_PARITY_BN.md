# KEEL Engineering Gate — PostgreSQL Database ACL Parity

**তারিখ:** ১৬ ডিসেম্বর ২০২৬  
**অবস্থা:** Milestone 07 — **IN PROGRESS / NOT PASSED**

## এই pass-এর লক্ষ্য

চারটি PostgreSQL service-এর migration DDL, runtime SQL access pattern, runtime-role verifier এবং `tools/provision-mtls-test-databases.sh`-এর grants একসঙ্গে পর্যালোচনা করা হয়েছে। লক্ষ্য ছিল runtime service account-কে প্রয়োজনীয় ন্যূনতম privilege দেওয়া হচ্ছে কি না এবং database-level privilege escalation startup-এর সময় ধরা পড়ছে কি না যাচাই করা।

## পাওয়া gap এবং পরিবর্তন

আগের Witness runtime verifier নিচের database-level ক্ষমতাগুলো প্রত্যাখ্যান করত, কিন্তু Enrollment Authority, Account Anchor এবং Global Tree Anchor verifier-এ সমমানের পরীক্ষা ছিল না:

- database-level `CREATE`;
- database-level `TEMPORARY`;
- সরাসরি বর্তমান database-এর owner হওয়া;
- database owner role-এর member হওয়া—`NOINHERIT` থাকলেও membership থাকা।

তিনটি verifier-এ Witness-এর সমতুল্য fail-closed পরীক্ষা যোগ করা হয়েছে। Runtime role-এ privilege metadata পাওয়া না গেলেও verifier নিরাপদভাবে reject করে। Provisioner আগের hardening থেকে runtime role তৈরির সময় `NOBYPASSRLS`-সহ স্পষ্ট least-privilege role attributes ব্যবহার করে; database-এ `PUBLIC`-এর privileges সরিয়ে runtime role-কে `CONNECT`-এ সীমাবদ্ধ রাখে।

## PostgreSQL integration regression tests

তিনটি service-এর PostgreSQL build-tagged integration test-এ এখন নিচের negative case যোগ আছে:

1. PostgreSQL-এর default `PUBLIC TEMPORARY` privilege runtime role-এ কার্যকর হলে verifier reject করবে; এরপর `PUBLIC` থেকে privilege revoke করে verifier আবার pass করে কি না দেখা হবে;
2. runtime role-কে আলাদাভাবে database `CREATE` ও `TEMPORARY` দেওয়া হলে verifier reject করবে;
3. runtime role-কে সরাসরি database owner করলে verifier reject করবে;
4. একটি অস্থায়ী `NOLOGIN`, non-superuser owner role-কে database owner করে runtime role-কে ওই role-এর member করলে verifier reject করবে—এটি `NOINHERIT` runtime role-এ explicit owner-membership check-টি পরীক্ষা করে;
5. প্রতিটি negative case-এর পরে temporary privilege, membership ও ownership ফিরিয়ে দিয়ে least-privilege runtime role আবার গ্রহণযোগ্য কি না যাচাই করা হবে।

Test helper-গুলো শুধু disposable `*_test` PostgreSQL database-এ চালানোর জন্য। PUBLIC-এর default `CREATE`/`TEMPORARY` ACL সরিয়ে test role-গুলোর privilege আলাদা করে যাচাই করা হয়। CI workflow-তে PostgreSQL-tagged package test `-p 1` দিয়ে serial করা হয়েছে, কারণ package-গুলো একই disposable database ব্যবহার করে এবং এই negative tests database ACL সাময়িকভাবে পরিবর্তন করে।

## Static grant/query reconciliation

Provisioner-এর চারটি grant block এবং সংশ্লিষ্ট service SQL/migration pattern মিলিয়ে দেখা হয়েছে:

- Enrollment Authority reservation-এর জন্য SELECT, নির্দিষ্ট reservation field-এ INSERT, এবং কেবল attestation/issue timestamp field-এ UPDATE;
- Witness-এর account/event/Merkle/issuer trust object-গুলোর প্রয়োজনীয় SELECT/INSERT, সীমিত mutable column UPDATE, frontier compaction-এর DELETE, এবং event sequence-এর USAGE;
- Account Anchor state-এর নির্দিষ্ট mutable field UPDATE এবং append-only history SELECT/INSERT;
- Global Tree Anchor state-এর প্রয়োজনীয় mutable field UPDATE এবং append-only history SELECT/INSERT।

এই source-level comparison-এ কোনো ব্যবহৃত table বা sequence-এর অনুপস্থিত runtime grant শনাক্ত হয়নি। এটি SQL ACL catalog-এর live query নয়; বাস্তব PostgreSQL-এ কার্যকর privilege যাচাই integration run-এর অংশ হিসেবেই বাকি আছে।

## যাচাইকৃত ফলাফল

| যাচাই | ফলাফল |
|---|---|
| `go test -count=1 ./...` | PASS |
| `go vet ./...` | PASS |
| `go build ./cmd/...` | PASS |
| `gofmt` check | PASS |
| ৭টি critical Go package-এর targeted `-race` tests | PASS |
| PostgreSQL-tagged সব package-এর compile/type-check (`-run '^$'`, compile-only `lib/pq` shim) | PASS — compile only |
| PostgreSQL provisioner contract test | PASS |
| Database URL policy tests | ৭/৭ PASS |
| mTLS gate preflight tests | ৭/৭ PASS |
| mTLS fixture generator tests | ৮/৮ PASS |
| Shell syntax check | PASS |
| তিনটি GitHub Actions workflow-এর YAML parse | PASS |
| তিনটি workflow-এ full-SHA action pin audit | PASS |

### যা এখনো চালানো হয়নি

এই execution environment-এ `psql`, `postgres`, `initdb`, Docker এবং Podman পাওয়া যায়নি। `lib/pq`-এর আসল module download-এ আগের network/DNS সীমাবদ্ধতাও রয়েছে। তাই PostgreSQL-tagged test source compile-only shim দিয়ে type-check করা হয়েছে; **কোনো real PostgreSQL integration test চালানো হয়নি**। Five-process mTLS acceptance-ও এখানে চালানো হয়নি। CI workflow-তে PostgreSQL 18.7 service-backed integration এবং serial race job সংজ্ঞায়িত আছে, কিন্তু এই pass-এ কোনো remote CI run result পাওয়া যায়নি।

## Repository/Git সীমাবদ্ধতা

এই source bundle-এ `.git` metadata নেই। পূর্বে connected GitHub write attempt `403 Resource not accessible by integration` ফিরিয়েছে। এই pass-এ কোনো remote commit, branch, issue বা PR তৈরি/পুশ করা হয়নি।

## পরবর্তী gate

1. PostgreSQL 18.7-এ `go test -p 1 -tags postgres -count=1 ./...` চালিয়ে নতুন negative ACL cases বাস্তবে যাচাই;
2. একই CI environment-এ `go test -p 1 -tags postgres -race -count=1 -timeout=180s ./...` চালানো;
3. five-process mTLS acceptance gate চালানো;
4. ফলাফল পাস হলে API PostgreSQL persistence/transaction acceptance এবং Milestone 07-এর অবশিষ্ট acceptance criteria বন্ধ করা।

**সিদ্ধান্ত:** source-level hardening এবং non-live verification সম্পন্ন। বাস্তব PostgreSQL evidence ছাড়া Milestone 07 বন্ধ করা হবে না।
