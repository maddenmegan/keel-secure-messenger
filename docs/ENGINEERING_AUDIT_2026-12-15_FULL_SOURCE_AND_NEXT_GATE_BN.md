# KEEL — পূর্ণ Source Audit ও পরবর্তী Engineering Gate

**তারিখ:** ১৫ ডিসেম্বর ২০২৬  
**Audit baseline:** `keel-pgpass-file-hardening-2026-12-15.tar.gz`  
**Baseline SHA-256:** `f4a680bf016b4facf1d09b5c6442ef59e12a56a3eef3d77e917b9aa9b0f8d786`  
**ফলাফল:** Source audit সম্পন্ন; একটি গুরুত্বপূর্ণ mTLS database-target validation gap ঠিক করা হয়েছে। Milestone 07 এখনো `IN PROGRESS / NOT PASSED`।

## 1. Archive ও source integrity

- Input archive-এর SHA-256 checksum sidecar-এর সঙ্গে মিলে গেছে।
- Archive-এ ৩২০টি entry: ২৬৬টি regular file এবং directory entry; path traversal/absolute path entry পাওয়া যায়নি; symlink/hardlink entry ছিল না।
- Extract করা source tree-তে `.env`, PEM/private-key, `.p12/.pfx`, SQLite/database dump, Python bytecode বা `.pyc` artifact পাওয়া যায়নি।
- Source tree-তে Git metadata নেই; তাই local Git diff/status/commit যাচাই করা যায়নি।
- তিনটি GitHub Actions workflow-এর YAML parse হয়েছে এবং সব external Action reference পূর্ণ commit SHA-তে pinned।

## 2. গুরুত্বপূর্ণ audit finding — ঠিক করা হয়েছে

### Finding: PostgreSQL URL query দিয়ে loopback guard bypass সম্ভব ছিল

**Severity: High (acceptance harness boundary / test-environment safety)**

পূর্বের `run-mtls-process-gate.sh` চারটি database URL-এর `hostname` loopback কিনা এবং database name `_test` দিয়ে শেষ কিনা যাচাই করত। কিন্তু libpq URI query string-এর `host`, `hostaddr`, `service` বা `options`-এর মতো parameter-গুলোকে block করত না। ফলে URI authority-তে `127.0.0.1` থাকলেও query override দিয়ে connection target/connection settings পাল্টানোর সম্ভাবনা ছিল। এটি harness-এর “loopback-only” safety claim দুর্বল করত।

**সংশোধন:**
- `tools/validate-mtls-database-urls.py` যোগ করা হয়েছে।
- Harness এখন service start/build-এর আগে চারটি database URL-ই নতুন validator দিয়ে পরীক্ষা করে।
- কেবল `sslmode` query অনুমোদিত; সেটিও একবার এবং allowlisted value হতে হবে।
- `host`, `hostaddr`, `service`, `options`, duplicate parameter, malformed query, non-loopback host, invalid port, control character, duplicate database target ও duplicate runtime username reject হয়।
- নতুন `tools/test_mtls_database_url_policy.py`-তে ৭টি regression test যোগ হয়েছে।
- Backend GitHub Actions job ও `tools/verify-local.sh`-এ নতুন test যুক্ত হয়েছে।
- Existing provisioner contract test-এ harness validator invocation নিশ্চিত করার assertion যোগ হয়েছে।

## 3. অন্য গুরুত্বপূর্ণ পর্যবেক্ষণ

### 3.1 Database provisioning

Provisioner-এর বর্তমান source review-এ পাওয়া গেছে:
- Admin URI password-free; loopback host ও restricted URI query যাচাই করে।
- Admin secret private temporary `.pgpass` file-এ যায়; mode `0600`, parent directory `0700`; script exit-এ temporary directory পরিষ্কার হয়।
- Interactive password prompt no-echo; non-interactive CI input `PGPASSWORD` থেকে নেওয়ার পর child process চালানোর আগে unset হয়।
- চারটি database, চারটি migration-owner এবং চারটি runtime role আলাদা; runtime roles non-superuser এবং schema grants column/table scoped।
- Migration-owner roles migration শেষে `NOLOGIN`; runtime overlay mode `0600`; migration credentials overlay-তে লেখা হয় না।
- Provisioner existing DB/role reuse করতে অস্বীকার করে এবং failure cleanup কেবল এই invocation-এ তৈরি করা object-গুলোর জন্য।

**সীমাবদ্ধতা:** এসব SQL/ACL behavior বাস্তব PostgreSQL server-এ execute করে যাচাই করা যায়নি। Provisioner contract test source/command behavior যাচাই করে; এটি live DB acceptance-এর বিকল্প নয়।

### 3.2 mTLS process harness

- Environment files regular non-symlink এবং mode `0600/0400` হতে হয়।
- Private key files group/other permission reject করে; cert/key pair ও fingerprint allowlist preflight আছে।
- Negative client certificates সংশ্লিষ্ট client CA-তে trusted, কিন্তু pin list-এ অনুপস্থিত—এটি rejection test-কে meaningful করে।
- Four stateful services PostgreSQL-tagged build দিয়ে তৈরি হয়; API process deliberately in-memory test storage-এ চলে।
- Harness signed first-device bootstrap এবং exact idempotent retry চালায়; চার listener-এ missing-cert, unpinned identity এবং TLS 1.2 rejection পরীক্ষা করে।

**সীমাবদ্ধতা:** Five-process harness-এর সফল execution এখনো হয়নি। API-র নিজস্ব durable PostgreSQL storage এই harness দ্বারা প্রমাণিত হয় না; সেটি আলাদা PostgreSQL-tagged API integration tests-এর বিষয়।

### 3.3 Android build

- Android source, Gradle build scripts এবং workflow উপস্থিত।
- Repository snapshot-এ Gradle wrapper নেই; বর্তমান execution environment-এ `gradle` executable-ও নেই। তাই Android unit test/APK assemble এখানে চালানো যায়নি। GitHub Actions-এ Gradle install করে Android workflow চালানোর configuration আছে, কিন্তু remote workflow result পাওয়া যায়নি।

### 3.4 Repository/remote state

- Source archive-এ `.git` metadata নেই।
- Connected GitHub integration দিয়ে repository read করা যায়, কিন্তু write calls-এ `403 Resource not accessible by integration` পাওয়া গেছে।
- তাই এই pass-এ কোনো remote branch, commit, issue বা PR তৈরি/পরিবর্তন করা হয়নি।

## 4. এই pass-এ চালানো validation

| Check | Result |
|---|---|
| PKI fixture generator | ৮/৮ PASS |
| PostgreSQL provisioner contract | PASS |
| Database URL policy regression | ৭/৭ PASS |
| mTLS certificate preflight | ৭/৭ PASS |
| Go formatting | PASS |
| `go test ./...` | PASS |
| `go vet ./...` | PASS |
| `go build ./cmd/...` | PASS |
| Targeted Go race tests (৯ critical packages) | PASS |
| Crypto envelope self-test | ৩২ checks PASS |
| Root recovery payload self-test | ৮ checks PASS |
| Bouncy Castle root signer self-test | ২০ checks PASS |
| Shell syntax checks | PASS |
| ৩টি GitHub Actions YAML parse | PASS |
| GitHub Actions full-SHA pin audit | PASS |

**যা PASS বলা যাচ্ছে না:** Full-repository Go race suite এই execution environment-এ নির্ধারিত সময়ের মধ্যে শেষ হয়নি। PostgreSQL-tagged compile-এ `github.com/lib/pq v1.12.3` download DNS/network error-এ ব্যর্থ হয়েছে। কোনো live PostgreSQL server, Docker/Podman বা `psql` executable নেই।

## 5. পরবর্তী পরিকল্পিত কাজ — Milestone 07

1. GitHub write permission ঠিক করে source snapshot-কে নতুন branch-এ import; initial `main` history replace নয়।
2. Pull request-এ reviewable source tree, এই audit report এবং checksum evidence অন্তর্ভুক্ত করা।
3. GitHub runner-এ PostgreSQL 18 integration job চালিয়ে migrations, schema constraints, owner/runtime ACL, restart/durability ও race tests-এর প্রকৃত logs পর্যালোচনা।
4. Dedicated five-process mTLS job চালিয়ে চারটি isolated database, four stateful services এবং API bootstrap path যাচাই।
5. API PostgreSQL startup/integration behavior আলাদাভাবে যাচাই; memory-only mTLS harness-কে durable API acceptance হিসেবে গণ্য না করা।
6. Android workflow চালিয়ে unit tests এবং debug/release assemble result সংগ্রহ।
7. সব acceptance evidence review না হওয়া পর্যন্ত Milestone 07 বন্ধ না করা।

## 6. Gate decision

**Milestone 07 — IN PROGRESS / NOT PASSED.**

এই pass-এ loopback database-target guard-এর একটি গুরুত্বপূর্ণ bypass vector বন্ধ করা হয়েছে এবং regression coverage যোগ হয়েছে। এটি source-level hardening; live PostgreSQL/mTLS acceptance বা production readiness-এর প্রমাণ নয়।

## 7. Follow-up audit — ১৬ ডিসেম্বর ২০২৬

### Finding: তিনটি service-এর runtime-role verifier elevated role attributes ধরছিল না

চারটি service-এর database runtime verifier তুলনা করে দেখা যায়, Enrollment Authority `SUPERUSER`, `CREATEROLE`, `CREATEDB`, `REPLICATION` এবং `BYPASSRLS` role attributes নিষিদ্ধ করলেও Witness, Account Anchor এবং Global Tree Anchor কেবল `SUPERUSER` পরীক্ষা করছিল। Provisioner নিজে সব runtime role-কে non-privileged হিসেবে তৈরি করে; কিন্তু পরে কোনো operational mistake বা manual role alteration হলে বাকি তিনটি service অতিরিক্ত administrative ক্ষমতাসম্পন্ন role নিয়ে startup করতে পারত।

**সংশোধন:**
- `backend/internal/recoverywitness/sql_runtime.go`
- `backend/internal/accountanchor/sql_store.go`
- `backend/internal/treeanchor/sql_store.go`

এই তিন verifier-এ Enrollment Authority-র সমমানের পাঁচটি role attribute পরীক্ষা যোগ করা হয়েছে। Role lookup থেকে row না পেলেও verifier fail-closed থাকে (`COALESCE(..., true)`)।
- `tools/test_mtls_db_provisioner.py`-তে চার service-এর নির্দিষ্ট runtime-role verifier-এ এই পাঁচটি নিষিদ্ধ attribute প্রত্যেকটি উল্লেখ আছে—এমন regression contract যোগ হয়েছে।

**Follow-up validation:**

| Check | Result |
|---|---|
| PKI fixture generator | ৮/৮ PASS |
| PostgreSQL provisioner/runtime-role contract | PASS |
| Database URL policy | ৭/৭ PASS |
| mTLS certificate preflight | ৭/৭ PASS |
| Shell syntax | PASS |
| Go formatting | PASS |
| `go test ./...` | PASS |
| `go vet ./...` | PASS |
| `go build ./cmd/...` | PASS |
| Targeted race tests: Account Anchor, Witness, Global Anchor, Enrollment Authority | ৪/৪ packages PASS |
| GitHub Actions SHA pin audit | PASS |

**এখনো যাচাই করা হয়নি:** এই environment-এ `psql`, PostgreSQL server, Docker/Podman নেই। তাই elevated role attribute-সহ বাস্তব PostgreSQL negative test, PostgreSQL-tagged integration suite এবং five-process acceptance চালানো যায়নি। Static regression contract live PostgreSQL test-এর বিকল্প নয়।

### Updated gate decision

**Milestone 07 — IN PROGRESS / NOT PASSED.** Runtime-role verifier-গুলোর administrative privilege boundary এখন source-level-এ সমন্বিত; live PostgreSQL integration এবং five-process mTLS gate এখনো বাকি।

## 8. PostgreSQL runtime-role elevated-attribute integration tests — ১৬ ডিসেম্বর ২০২৬

চারটি service-এর PostgreSQL-tagged lifecycle integration test-এ এখন runtime role-এর পাঁচটি administrative attribute আলাদাভাবে চালু করে verifier-এর rejection পরীক্ষা যোগ করা হয়েছে:

- `SUPERUSER`
- `CREATEROLE`
- `CREATEDB`
- `REPLICATION`
- `BYPASSRLS`

প্রতিটি attribute test-এর ধাপ: privileged disposable DB administrator দিয়ে role attribute সাময়িকভাবে enable → service-specific runtime verifier call → attribute reset → verifier দিয়ে least-privilege role পুনরায় গ্রহণযোগ্য কি না যাচাই। Role name `current_user` থেকে নেওয়া হয় এবং `pq.QuoteIdentifier` দিয়ে quote করা হয়।

পরীক্ষাগুলো অন্তর্ভুক্ত:
- `backend/internal/enrollmentauthority/sql_integration_test.go`
- `backend/internal/recoverywitness/sql_integration_test.go`
- `backend/internal/accountanchor/sql_integration_test.go`
- `backend/internal/treeanchor/sql_integration_test.go`

**পরিবেশগত শর্ত:** এই negative integration test চালাতে disposable test database-এর administrator superuser হতে হবে, কারণ PostgreSQL-এ `SUPERUSER`, `REPLICATION` ও `BYPASSRLS` privilege alter করার জন্য superuser অধিকার প্রয়োজন। Repository-র GitHub PostgreSQL service Docker image-এ bootstrap `POSTGRES_USER` superuser হওয়ায় workflow-এর বর্তমান test setup এই শর্ত পূরণ করে।

**এই pass-এ যাচাইকৃত:**

| Check | Result |
|---|---|
| `gofmt` | PASS |
| `go test ./...` (non-PostgreSQL build) | PASS |
| `go vet ./...` (non-PostgreSQL build) | PASS |
| `go build ./cmd/...` (non-PostgreSQL build) | PASS |
| PKI fixture generator | ৮/৮ PASS |
| PostgreSQL provisioner contract | PASS |
| Database URL policy | ৭/৭ PASS |
| mTLS certificate preflight | ৭/৭ PASS |
| Shell syntax | PASS |
| GitHub Actions full-SHA pin audit | PASS |

**যা চালানো যায়নি:** `go test -tags postgres -run '^$'`-এ `github.com/lib/pq v1.12.3` ডাউনলোডের সময় `proxy.golang.org`-এর DNS/network connection ব্যর্থ হয়েছে। তাই নতুন PostgreSQL-tagged test-গুলো compile বা live server-এ execute হয়েছে—এমন দাবি করা হচ্ছে না। CI PostgreSQL integration job-ই পরবর্তী authoritative verification।

### Updated next gate

1. CI PostgreSQL 18 job-এ চার service-এর পাঁচটি elevated-role attribute negative test বাস্তবে execute করানো।
2. PostgreSQL-tagged full integration ও PostgreSQL race test result পর্যালোচনা।
3. Five-process mTLS acceptance-এর log এবং database isolation/durability evidence যাচাই।
4. API PostgreSQL durability এবং Android build acceptance সম্পন্ন করা।

**Milestone 07 — IN PROGRESS / NOT PASSED.** Source-এ negative integration coverage যুক্ত হয়েছে; test-গুলি CI-তে সফলভাবে চলা এবং বাস্তব PostgreSQL/mTLS gate পাস করা এখনো বাকি।

### Additional hardening note

- Provisioner এখন runtime/migration-login role তৈরির সময় `NOBYPASSRLS` স্পষ্টভাবে সেট করে; আগের implicit PostgreSQL default-এর ওপর আর নির্ভর করা হয় না। চার service-এর integration fixture একই explicit non-privileged role attributes ব্যবহার করে। Provisioner contract test এ clause যাচাই করে।
- Actual `lib/pq` dependency download ব্যর্থ হওয়ায় একটি temporary local compile-only API shim দিয়ে `go test -tags postgres -run '^$' ./...` চালানো হয়েছে। এতে সব PostgreSQL-tagged package এবং নতুন test source-এর compile/type check হয়েছে; shim কোনো PostgreSQL driver register করে না, তাই এটি runtime test বা live integration PASS নয়।
- বিস্তারিত gate note: `docs/ENGINEERING_GATE_STATUS_2026-12-16_RUNTIME_ROLE_PRIVILEGE_TESTS_BN.md`।

- Enrollment Authority verifier-এও role lookup `COALESCE(..., true)` করা হয়েছে; এখন চারটি verifier-ই role metadata না পেলে fail-closed।
