# KEEL Engineering Gate Status — PostgreSQL Provisioner + Five-Process CI

**তারিখ:** 12 December 2026  
**Scope:** Milestone 07 — Real PostgreSQL Integration / mTLS process acceptance  
**Status:** `IN PROGRESS — NOT PASSED`

## এই pass-এ যা যোগ ও সংশোধন হয়েছে

1. `tools/provision-mtls-test-databases.sh` চারটি isolated `*_test` database, চারটি migration-owner role এবং চারটি আলাদা least-privilege runtime role তৈরি করে। প্রতিটি database-এ আলাদা migration binary চালানো হয়; migration-owner role migration শেষে `NOLOGIN` হয়।
2. Runtime grants বর্তমান PostgreSQL integration-test fixtures-এর column/table/sequence scope-এর সঙ্গে মেলানো হয়েছে। Witness runtime role-এর `TEMPORARY` privilege নেই। Public schema-তে তৈরি table, sequence ও function-এর PUBLIC privileges revoke করা হয়।
3. Provisioner pre-existing database/role overwrite করে না। ব্যর্থ হলে শুধু এই invocation-এর তৈরি করা object cleanup করার চেষ্টা করে। সফল হলে database রেখে দেয়; runtime-only DSN-সহ mode `0600` overlay লেখে।
4. Admin URL loopback-only এবং `sslmode` ছাড়া অতিরিক্ত libpq override option প্রত্যাখ্যান করে। Admin password process argument-এ রাখা হয় না; `psql`-কে environment দিয়ে দেওয়া হয়। নতুন role password SQL stdin দিয়ে পাঠানো হয়। Provisioning-এর জন্য PostgreSQL superuser প্রয়োজন—শুধু `CREATEROLE`/`CREATEDB` যথেষ্ট নয়।
5. `tools/run-mtls-process-gate.sh` দ্বিতীয় mode-0600/0400 database overlay নিতে পারে; migration-owner URL child service process-এ পাঠানোর আগে unset করে।
6. `.github/workflows/backend.yml`-এ dedicated `five-process-mtls` job যুক্ত হয়েছে: PostgreSQL service, PKI fixture generation, চার database provision/migration, তারপর পাঁচ-process mTLS ও signed-bootstrap acceptance harness।
7. নতুন PKI এবং database-provisioner tests `tools/verify-local.sh`-এ যুক্ত হয়েছে। Documentation-এ setup command ও superuser requirement আপডেট হয়েছে।

## Local verification evidence

| Check | Result |
|---|---|
| PKI fixture generator tests | PASS — 7/7 |
| PostgreSQL provisioner contract + mocked orchestration | PASS |
| mTLS certificate preflight tests | PASS — 7/7 |
| Shell syntax (`run-mtls-process-gate.sh`, provisioner, `verify-local.sh`) | PASS |
| Python compile checks | PASS |
| GitHub Actions YAML parse + five-process job structure check | PASS |
| `go test ./...` | PASS |
| `go vet ./...` | PASS |
| `go build ./cmd/...` | PASS |
| Selected Go race tests (bootstrap protocol, probe, HTTP API, Witness, both Anchors) | PASS |

**Important:** Provisioner contract test-এর mocked run কেবল shell orchestration, output-file format এবং mode যাচাই করে। এটি PostgreSQL server, SQL migration বা grants-এর বাস্তব execution নয়।

## এখনো যা প্রমাণিত হয়নি

- এই execution environment-এ `psql`, `docker`, `podman`, `postgres` বা `initdb` নেই; তাই live PostgreSQL database তৈরি, migrate, ACL verify বা database integration suite চালানো যায়নি।
- `go test -tags postgres -run '^$' ./...` চেষ্টা করা হয়েছে; `github.com/lib/pq v1.12.3` `proxy.golang.org` থেকে download করতে DNS/network failure হওয়ায় tagged compile-ও সম্পন্ন হয়নি।
- পাঁচটি আলাদা process-এর বাস্তব mTLS run হয়নি। নতুন GitHub Actions job শুধু source-এ যুক্ত; GitHub runner-এ execute হয়েছে এমন প্রমাণ নেই।
- পাঁচ-process harness-এর API এখনো ইচ্ছাকৃতভাবে in-memory test store ব্যবহার করে। এই harness API PostgreSQL durability প্রমাণ করে না; তা আলাদা PostgreSQL integration job-এর কাজ।
- GitHub-এ কোনো commit, push বা PR তৈরি করা হয়নি। এই source archive-এ `.git` metadata নেই।

## Gate decision ও পরবর্তী acceptance

Milestone 07-এর এই অংশ `IN PROGRESS / NOT PASSED` থাকবে, যতক্ষণ না GitHub Actions-এ বাস্তব PostgreSQL integration এবং `five-process-mtls` job দুটোই run করে সফল হয়। CI failure হলে প্রথমে migration-owner/schema privilege mismatch, Witness TEMPORARY check, runtime column grants, startup readiness এবং mTLS negative cases-এর log ধরে সংশোধন করতে হবে।

এরপরও production readiness আলাদা বিষয়: API PostgreSQL persistence, crash/restart recovery, backup/restore, key rotation/revocation এবং independent security review এখনো প্রয়োজন।
