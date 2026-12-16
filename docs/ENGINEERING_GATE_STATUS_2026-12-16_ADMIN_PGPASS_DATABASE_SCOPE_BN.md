# KEEL Engineering Gate — PostgreSQL Provisioner Admin .pgpass Scope Fix

**তারিখ:** ১৬ ডিসেম্বর ২০২৬  
**অবস্থা:** Milestone 07 — **IN PROGRESS / NOT PASSED**

## এই pass-এর লক্ষ্য

চারটি disposable PostgreSQL database তৈরি, migrate এবং runtime role grant করার সময় provisioner-এর admin authentication path যাচাই করা। বিশেষ করে admin `.pgpass` entry যেন database-ভেদে সঠিকভাবে match করে এবং অপ্রয়োজনীয়ভাবে host/port/user scope না বাড়ায়—এটি পরীক্ষা করা হয়েছে।

## পাওয়া blocker

`tools/provision-mtls-test-databases.sh` শুরুতে password-free admin URI-এর database-টির জন্য private `.pgpass` entry লিখছিল। কিন্তু migration ও grant phase-এ `psql_admin_db` একই admin user দিয়ে নতুন চারটি database-এ আলাদা URI ব্যবহার করে। `.pgpass`-এর database field exact-match হওয়ায় মূল database-এর entry নতুন database-গুলোর জন্য match করত না। Password-authenticated PostgreSQL server-এ এই `psql --no-password` সংযোগগুলো password না পেয়ে ব্যর্থ হতে পারত। আগের mocked `psql` contract এটি ধরেনি, কারণ mock `.pgpass` matching অনুকরণ করত না।

## পরিবর্তন

1. Password-file writer মূল admin database-এর জন্য exact-match entry লেখে।
2. প্রতিটি নতুন `*_test` database তৈরি হওয়ার পর provisioner সেই database-এর জন্য আলাদা exact-match admin entry append করে। Host, port, database এবং username—চারটি field-ই নির্দিষ্ট; কোনো wildcard database entry নেই।
3. Admin password parent shell-এর non-exported variable-এ থাকে শুধু চারটি exact entry লেখার সময় পর্যন্ত; এরপর `unset ADMIN_PASSWORD` করা হয়। Mocked child `psql` ও `go` process-এ password variable অনুপস্থিত—এটি contract test-এ যাচাই করা হয়।
4. `.pgpass` file এখনও mode `0600`, parent temporary directory `0700`; temporary directory cleanup trap-এ মুছে ফেলা হয়। Password process argv-তে দেওয়া হয় না, writer-এ stdin দিয়ে যায়, এবং `PGPASSWORD` child process শুরুর আগেই unset করা হয়।
5. `tools/test_mtls_db_provisioner.py`-এ regression assertions যোগ হয়েছে: চারটি নতুন database-এর জন্য exact admin entry, wildcard entry অনুপস্থিতি, এবং database-specific admin URI ব্যবহৃত হচ্ছে কি না। Runtime-role entries-ও database/user exact-match-এ যাচাই হয়।
5. Provisioner-এর URI-validation comment-ও নতুন matching policy অনুযায়ী হালনাগাদ হয়েছে।

## Verification ফলাফল

| যাচাই | ফলাফল |
|---|---|
| `python3 tools/test_mtls_db_provisioner.py` | PASS |
| `python3 tools/test_postgres_acl_isolation.py` | ৪/৪ PASS |
| `python3 tools/test_mtls_database_url_policy.py` | ৭/৭ PASS |
| `python3 tools/test_mtls_gate_preflight.py` | ৭/৭ PASS |
| `python3 tools/test_mtls_fixture_generator.py` | ৮/৮ PASS |
| `go test -count=1 ./...` | PASS |
| `go vet ./...` | PASS |
| `go build ./cmd/...` | PASS |
| `gofmt` check | PASS |
| Shell syntax check | PASS |
| GitHub Actions workflow YAML parse | ৩/৩ PASS |
| Action SHA pin audit | PASS — ৩ workflow-এর সব action ref full commit SHA |

একটি combined Python test command execution limit-এ fixture-generator suite চলাকালে থেমেছিল। Fixture-generator suite-টি আলাদাভাবে চালিয়ে ৮/৮ PASS পাওয়া হয়েছে। কোনো test timeout-কে PASS হিসেবে গণ্য করা হয়নি।

## GitHub remote status

Connected GitHub repository search-এ `maddenmegan/keel-secure-messenger`-এর সর্বশেষ দৃশ্যমান commit `a7f99e1d494c8eea645ee914d6abb7f5db9a5576` (`Initial commit`, ২০২৬-১২-০৯) পাওয়া গেছে। ওই commit-এর `push` event-এর জন্য workflow run পাওয়া যায়নি এবং combined commit status list-ও খালি ছিল। এই pass-এর local source change remote branch-এ commit/push করা হয়নি। আগের GitHub write-permission failure (`403 Resource not accessible by integration`) অমীমাংসিত।

## যা এখনো চালানো হয়নি

এই execution environment-এ `postgres`, `psql`, `initdb`, Docker বা Podman নেই। তাই এই pass-এ live PostgreSQL 18.7 provisioning, migration, runtime connection, ACL assertions বা পাঁচ-process mTLS acceptance চালানো হয়নি। Local Go unit suite PASS হওয়া live database acceptance-এর বিকল্প নয়।

## পরবর্তী gate

1. GitHub Actions-এ PostgreSQL 18.7 integration job-এ provisioner flow চালাতে হবে; বিশেষ করে নতুন DB-তে admin `.pgpass` match যাচাই করতে হবে।
2. চার migration-owner role থেকে runtime role handoff এবং runtime grants-এর live assertion চালাতে হবে।
3. PostgreSQL-tagged serial integration/race suite চালাতে হবে।
4. Five-process mTLS process gate চালিয়ে API/service connectivity এবং negative identity tests যাচাই করতে হবে।
5. CI evidence ছাড়া Milestone 07 close করা যাবে না।

**সিদ্ধান্ত:** একটি CI-blocking admin authentication mismatch source-level-এ সংশোধন করা হয়েছে এবং mocked contract-এ regression guard যোগ হয়েছে। Real PostgreSQL run ও remote CI evidence অনুপস্থিত; Milestone 07 এখনও **IN PROGRESS / NOT PASSED**।
