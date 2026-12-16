# KEEL Engineering Gate — PostgreSQL Integration Test ACL Isolation

**তারিখ:** ১৬ ডিসেম্বর ২০২৬  
**অবস্থা:** Milestone 07 — **IN PROGRESS / NOT PASSED**

## এই pass-এর লক্ষ্য

আগের PostgreSQL runtime-role negative tests test database-এর `PUBLIC` database ACL সাময়িকভাবে বদলাচ্ছিল। এই pass-এ পরীক্ষা করা হয়েছে, test স্বাভাবিকভাবে শেষ হোক বা `Fatal`-এ থামুক—test database-এর আগের `PUBLIC CREATE` এবং `PUBLIC TEMPORARY` privilege যেন অকারণে বদলে না যায়।

## পাওয়া সমস্যা

Enrollment Authority, Account Anchor এবং Global Tree Anchor-এর negative test helper-গুলো `PUBLIC TEMPORARY` grant করে পরে revoke করত; database privilege helper আবার `PUBLIC CREATE` ও `PUBLIC TEMPORARY` revoke করত। Witness runtime-role fixture-ও একইভাবে `PUBLIC TEMPORARY` revoke করত। এই code path-গুলো PostgreSQL-এর CI fresh database-এ প্রত্যাশিত ফল দিলেও আগে থেকে ACL-configured কোনো disposable `*_test` database-এর পূর্ববর্তী permission state বদলে দিতে পারত। কয়েকটি cleanup path কেবল test সফলভাবে নির্দিষ্ট ধাপে পৌঁছালে কাজ করত; `Fatal`-এর পরও original ACL restore হওয়ার নিশ্চয়তা ছিল না।

## পরিবর্তন

1. `backend/internal/testpostgres/public_database_acl.go` নামে PostgreSQL-tagged shared test helper যোগ করা হয়েছে।
2. Helper `pg_catalog.aclexplode` এবং `pg_catalog.acldefault` ব্যবহার করে database-এর কার্যকর `PUBLIC CREATE`/`PUBLIC TEMPORARY` grant snapshot করে। `datacl` NULL হলে PostgreSQL-এর default ACL-ও বিবেচনায় নেয়।
3. `PreservePublicDatabasePrivileges` test শুরুতেই `t.Cleanup` নিবন্ধন করে; test মাঝপথে fail হলেও original direct PUBLIC grant পুনরুদ্ধারের চেষ্টা করে।
4. Cleanup order-এর একটি অতিরিক্ত edge case-ও ঠিক করা হয়েছে: সাধারণ `defer db.Close()` `t.Cleanup`-এর আগে চলে, ফলে ACL restore callback বন্ধ connection পেত। চারটি integration test-এ admin DB connection close-ও `t.Cleanup`-এ সরানো হয়েছে। LIFO cleanup ordering-এ privilege restore আগে, connection close পরে চলে।
5. `SetPublicDatabasePrivilege` privilege name allowlist করে এবং identifier quote করে grant/revoke চালায়।
6. Enrollment Authority, Witness, Account Anchor এবং Global Tree Anchor—চারটি PostgreSQL integration fixture-ই shared helper ব্যবহার করে। আগে থেকে থাকা raw PUBLIC grant/revoke mutation সরানো হয়েছে।
7. `tools/test_postgres_acl_isolation.py`-এ ৪টি static contract test যোগ হয়েছে। এটি নিশ্চিত করে চারটি service helper ব্যবহার করে, shared helper ACL snapshot/cleanup রাখে, DB cleanup order ঠিক আছে, CI unit job এবং local verifier নতুন test চালায়।
8. `tools/test_mtls_db_provisioner.py`-এর পুরোনো source assertion shared helper-এর নতুন contract অনুযায়ী আপডেট করা হয়েছে। CI workflow-এর push/pull path filter ও unit job এবং `tools/verify-local.sh` আপডেট হয়েছে।

## Verification ফলাফল

| যাচাই | ফলাফল |
|---|---|
| `go test -count=1 ./...` | PASS |
| `go vet ./...` | PASS |
| `go build ./cmd/...` | PASS |
| `gofmt` check | PASS |
| পরিবর্তিত চারটি package-এর targeted `-race` test | PASS |
| PostgreSQL-tagged `go test -run '^$' ./...` compile/type-check | PASS — compile only, temporary `lib/pq` shim |
| PostgreSQL-tagged `go vet ./...` | PASS — temporary compile-only `lib/pq` shim |
| PostgreSQL-tagged `go build ./cmd/...` | PASS — temporary compile-only `lib/pq` shim |
| নতুন ACL isolation contract test | ৪/৪ PASS |
| PostgreSQL provisioner contract test | PASS |
| Database URL policy tests | ৭/৭ PASS |
| mTLS gate preflight tests | ৭/৭ PASS |
| mTLS fixture generator tests | ৮/৮ PASS |
| Shell syntax check | PASS |
| তিনটি GitHub Actions workflow YAML parse | PASS |
| Action SHA pin audit | PASS — সব action ref full commit SHA |

পূর্ণ repository-র `go test -p 1 -race -count=1 -timeout=120s ./...` এই execution pass-এ time limit-এর মধ্যে শেষ হয়নি। এটিকে PASS হিসেবে গণ্য করা হয়নি। পরিবর্তিত চারটি package-এর targeted race tests আলাদাভাবে পাস করেছে।

## যা এখনো চালানো হয়নি

এই runtime-এ `postgres`, `psql`, `initdb`, Docker বা Podman নেই এবং আসল `github.com/lib/pq` module download-এর network/DNS বাধা রয়েছে। PostgreSQL-tagged test source compile/type-check, vet ও build-এর জন্য সাময়িক compile-only shim ব্যবহৃত হয়েছে; এতে PostgreSQL driver register হয় না। তাই **এই pass-এ কোনো real PostgreSQL integration test চালানো হয়নি**। PostgreSQL 18.7-backed CI job এবং five-process mTLS acceptance-এর remote result-ও পাওয়া যায়নি।

## Repository/Git সীমাবদ্ধতা

Source snapshot-এ `.git` metadata নেই। GitHub write integration-এর পূর্বের `403 Resource not accessible by integration` সীমাবদ্ধতা বহাল; এই pass-এ কোনো branch, commit বা PR তৈরি/পুশ করা হয়নি।

## পরবর্তী gate

1. PostgreSQL 18.7-এ চারটি service-এর বাস্তব integration suite চালিয়ে ACL snapshot/restore এবং elevated-role negative cases নিশ্চিত করা।
2. PostgreSQL-tagged serial race suite সম্পন্ন করা।
3. Five-process mTLS process gate চালানো।
4. CI evidence পর্যালোচনা করে Milestone 07-এর API persistence এবং migration/restore acceptance criteria বন্ধ করা।

**সিদ্ধান্ত:** Integration test-এর PUBLIC ACL isolation source-level-এ শক্ত করা হয়েছে এবং non-live checks পাস করেছে। Live PostgreSQL ও five-process acceptance ছাড়া Milestone 07 বন্ধ করা যাবে না।
