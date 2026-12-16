# KEEL — পরবর্তী Engineering Gate: PostgreSQL Acceptance ও Process-level mTLS

তারিখ: ১১ ডিসেম্বর ২০২৬  
পরীক্ষিত baseline: `08K Witness DB ACL hardening` source archive; SHA-256 যাচাই করা হয়েছে।

## এই pass-এ যা নিশ্চিত হয়েছে

- সর্বশেষ source archive-এর SHA-256 sidecar-এর সঙ্গে মিলে গেছে।
- Archive extract করে backend source পাওয়া গেছে; extracted tree-তে `.git` metadata নেই, তাই branch/commit বা remote sync যাচাই করা যায়নি।
- `backend`-এ `go test ./...` সফল হয়েছে।
- `backend`-এ `go test -race ./...` সফল হয়েছে।
- `go vet ./...` একই ৩০০-সেকেন্ডের command window-এ শেষ হয়নি; এটিকে pass বলা যাবে না।
- এই runtime-এ `psql`, `postgres`, `pg_ctl`, `initdb`, Docker, Podman বা `nerdctl` পাওয়া যায়নি। কোনো PostgreSQL connection environment-ও পাওয়া যায়নি। ফলে tagged integration tests live DB-তে চালানো সম্ভব হয়নি।

## Source inspection-এ পাওয়া gate gap

1. PostgreSQL-tagged lifecycle tests আছে:
   - `internal/store/postgres_integration_test.go`
   - `internal/httpapi/postgres_recovery_integration_test.go`
   - `internal/accountanchor/sql_integration_test.go`
   - `internal/recoverywitness/sql_integration_test.go`
   - `internal/enrollmentauthority/sql_integration_test.go`
   - `cmd/api/postgres_startup_integration_test.go`
2. Global Tree Anchor-এর SQL implementation `internal/treeanchor/sql_store.go`-এ আছে; কিন্তু `treeanchor` package-এ আলাদা `//go:build postgres` SQL lifecycle acceptance test পাওয়া যায়নি। বর্তমান `treeanchor` tests মূলত memory/service ও HTTP contract layer কভার করে। এটি পরের implementation task হওয়া উচিত।
3. Account Anchor, Global Tree Anchor, Witness এবং Enrollment Authority-র HTTP/mTLS tests `httptest`-ভিত্তিক। Witness ও Enrollment Authority-তে TLS 1.3, CA validation, fingerprint allowlist negative case আছে; Account Anchor ও Global Anchor-এও mTLS contract tests আছে। কিন্তু আলাদা executable process-গুলো একসঙ্গে চালিয়ে API → Enrollment Authority → Witness → Account Anchor এবং Witness → Global Anchor trust path যাচাই করে এমন process-level E2E test inventory-তে পাওয়া যায়নি।
4. `compose.postgres-test.yaml` disposable PostgreSQL service সংজ্ঞায়িত করে, কিন্তু বর্তমান runtime-এ container engine অনুপস্থিত; compose service চালানো যায়নি।

## পরবর্তী কাজের নির্দিষ্ট ক্রম

### Gate A — Global Tree Anchor SQL acceptance test যোগ করা

নতুন `internal/treeanchor/sql_integration_test.go` (`//go:build postgres`) তৈরি করতে হবে। Test-এ:
- শুধু loopback host এবং `*_test` database allow করতে হবে;
- migration দুইবার চালিয়ে idempotency এবং checksum/schema verification পরীক্ষা;
- runtime role-এ migration-owner/superuser প্রত্যাখ্যান এবং least-privilege grant পরীক্ষা;
- initial empty anchor head, first anchor, exact idempotent replay, next valid head + consistency proof, stale/rollback বা mismatched head reject;
- দুই concurrent process/connection একই base head থেকে ভিন্ন candidate advance করলে ঠিক একটি success;
- append-only history-তে UPDATE/DELETE/TRUNCATE reject;
- DB reconnect/restart-এর পর persisted head/history যাচাই;
- singleton runtime lock-এর second-holder rejection;
- malformed signature, wrong Witness key/log ID, bad consistency proof এবং receipt mismatch fail-closed.

### Gate B — সব PostgreSQL acceptance suites এক disposable DB matrix-এ চালানো

কমপক্ষে আলাদা database/role:
- API application DB;
- Enrollment Authority DB;
- Witness DB;
- Account Anchor DB;
- Global Tree Anchor DB.

প্রতিটি DB-তে owner migration এবং restricted runtime role আলাদা রাখতে হবে। Witness DB-তে `PUBLIC`-এর inherited `TEMPORARY` permission revoke করার runbook step অবশ্যই প্রয়োগ ও assertion করতে হবে। Test cleanup কেবল নাম-যাচাইকৃত disposable `*_test` DB-তে সীমাবদ্ধ থাকবে।

### Gate C — Process-level mTLS integration harness

প্রতিটি binary-কে আলাদা OS process হিসেবে start করতে হবে; test server বা in-process handler দিয়ে এই gate পূরণ হবে না। Test harness-এ:
- ephemeral test CA এবং আলাদা server/client certificate তৈরি;
- প্রতিটি client cert fingerprint allowlist-এ exact bind;
- API client → Enrollment Authority এবং API client → Witness; Witness client → Account Anchor ও Global Anchor;
- valid certificate সফল; missing cert, wrong CA, wrong fingerprint, expired cert, wrong EKU, hostname/SAN mismatch, TLS 1.2 downgrade reject;
- dependency বন্ধ/timeout হলে API bootstrap fail-closed; Witness registration ছাড়া API account commit না করা;
- exact retry idempotency এবং mismatched retry conflict;
- process restart-এর পর durable SQL state বজায় থাকা;
- service singleton lock duplicate process-কে fail করানো;
- logs-এ secret/private key/token না থাকা;
- child process cleanup ও port/database isolation deterministic হওয়া.

### Gate D — CI acceptance

একটি required CI job-এ pinned PostgreSQL image, বাস্তব `github.com/lib/pq` dependency, সব migration binary build, সব `-tags postgres` tests এবং process-level harness চালাতে হবে। CI-র `KEEL_TEST_*_DATABASE_URL` অনুপস্থিত হলে skip নয়, hard failure হতে হবে। Artifact হিসেবে test logs, PostgreSQL version, migration checksums এবং test summary সংরক্ষণ করতে হবে।

## বর্তমান blocker ও নিরাপত্তা সীমা

এই execution environment-এ database server/client/container runtime নেই এবং PostgreSQL credentials/URL নেই। তাই migration, grants, SQL locking, append-only trigger, restart durability বা cross-process integration বাস্তবে যাচাই করা হয়নি। `go test ./...` ও race tests কেবল non-postgres test suite-এর সফলতা। কোনো live PostgreSQL claim, production readiness claim বা GitHub push/PR claim করা হচ্ছে না।

আরও একটি source-level concern: Global Tree Anchor-এর SQL schema migration/runtime-role verification ও history logic-কে test coverage-এ আনতে হবে; কেবল memory anchor tests SQL correctness প্রমাণ করে না। Process-level mTLS harness না হওয়া পর্যন্ত certificate boundary-এর সমন্বিত topology-ও অপ্রমাণিত থাকবে।

## এই pass-এর পরিবর্তন

শুধু এই রিপোর্ট যোগ হয়েছে। Runtime unavailable থাকায় production/backend logic-এ অনুমানভিত্তিক পরিবর্তন করা হয়নি।
