# KEEL — Runtime Role Privilege Negative Tests

**তারিখ:** ১৬ ডিসেম্বর ২০২৬  
**Gate:** Milestone 07 — PostgreSQL runtime-role privilege boundary  
**ফলাফল:** Source/test implementation complete; live PostgreSQL acceptance pending.

## কী যুক্ত হয়েছে

চারটি PostgreSQL-backed service-এর integration lifecycle test-এ runtime role-এর নিচের প্রতিটি elevated attribute আলাদাভাবে enable করে service verifier-এর rejection নিশ্চিত করার test যুক্ত হয়েছে:

1. `SUPERUSER`
2. `CREATEROLE`
3. `CREATEDB`
4. `REPLICATION`
5. `BYPASSRLS`

প্রতিটি পরীক্ষার শেষে attribute reset করে verifier আবার least-privilege role গ্রহণ করে কি না নিশ্চিত করা হয়। চারটি verifier-ই role metadata lookup `COALESCE(..., true)` দিয়ে fail-closed রাখে। Role name runtime connection থেকে পড়া এবং identifier হিসেবে quote করা হয়।

পরীক্ষাগুলো:
- Enrollment Authority — `backend/internal/enrollmentauthority/sql_integration_test.go`
- Witness — `backend/internal/recoverywitness/sql_integration_test.go`
- Account Anchor — `backend/internal/accountanchor/sql_integration_test.go`
- Global Tree Anchor — `backend/internal/treeanchor/sql_integration_test.go`

## Provisioner hardening

`tools/provision-mtls-test-databases.sh` এখন runtime এবং migration-login role তৈরির সময় স্পষ্টভাবে `NOBYPASSRLS` নির্ধারণ করে। চার integration fixture-ও একই non-privileged attributes স্পষ্টভাবে ঘোষণা করে। Static provisioner contract test এই clause যাচাই করে।

## যাচাইকৃত ফলাফল

| Verification | Result |
|---|---|
| `gofmt` | PASS |
| `go test ./...` (normal build) | PASS |
| `go vet ./...` | PASS |
| `go build ./cmd/...` | PASS |
| `go test -tags postgres -run '^$' ./...` using a temporary compile-only `lib/pq` API shim | PASS — compile/type check only; no driver, DB connection or tests executed |
| PKI fixture generator | ৮/৮ PASS |
| PostgreSQL provisioner contract | PASS |
| Database URL policy | ৭/৭ PASS |
| mTLS certificate preflight | ৭/৭ PASS |
| Shell syntax | PASS |
| GitHub Actions full-SHA pin audit | PASS |

## সীমাবদ্ধতা

বাস্তব `github.com/lib/pq v1.12.3` ডাউনলোড `proxy.golang.org` DNS/network failure-এ আটকে যায়। তাই tagged compile-এর জন্য সাময়িক local compile-only API shim ব্যবহার করা হয়েছে। ওই shim PostgreSQL driver register করে না এবং database test চালায়নি। Local environment-এ PostgreSQL server, `psql`, Docker/Podman নেই।

এই test-গুলো চালাতে CI PostgreSQL job-এর মতো disposable database administrator superuser হতে হবে; `SUPERUSER`, `REPLICATION` ও `BYPASSRLS` attribute enable/disable করার জন্য তা প্রয়োজন।

## সিদ্ধান্ত

**Milestone 07 — IN PROGRESS / NOT PASSED.** Source, verifier এবং integration-test coverage প্রস্তুত; CI-তে বাস্তব PostgreSQL integration, five-process mTLS, API persistence এবং Android acceptance এখনো বাকি।
