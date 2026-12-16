# KEEL — Milestone 07 Final Gate Attempt

**তারিখ:** ১৬ ডিসেম্বর ২০২৬  
**সিদ্ধান্ত:** **BLOCKED — NOT COMPLETE**  
**কারণ:** Source-level checks পাস করেছে, কিন্তু এই execution environment-এ বাস্তব PostgreSQL server/container এবং GitHub Actions write/dispatch access নেই। তাই live PostgreSQL acceptance ও five-process mTLS evidence তৈরি করা যায়নি।

## এই pass-এ পুনরায় যাচাই করা হয়েছে

### Source ও archive integrity

- সর্বশেষ source archive-এর SHA-256 sidecar যাচাই হয়েছে।
- Archive-এ 330টি entry; 275টি regular file; absolute path, `..` traversal, symlink বা hardlink পাওয়া যায়নি।
- Source snapshot-এ `.git` metadata নেই; তাই এই স্থানীয় snapshot থেকে authoritative Git diff/commit তৈরি করা হয়নি।

### Python acceptance / contract tests

| Suite | ফলাফল |
|---|---:|
| mTLS fixture generator | 8/8 PASS |
| PostgreSQL provisioner contract | PASS |
| PostgreSQL URL policy | 7/7 PASS |
| mTLS certificate preflight | 7/7 PASS |
| PostgreSQL ACL cleanup/isolation contract | 4/4 PASS |

মোট ২৬টি counted assertions/unit cases-এর পাশাপাশি provisioner contract suite-ও PASS করেছে।

### Go backend verification

- `gofmt -l ./cmd ./internal ./migrations` — PASS
- `go test -count=1 ./...` — PASS
- `go vet ./...` — PASS
- `go build ./cmd/...` — PASS
- PostgreSQL-facing critical packages-এর race tests — PASS
- Race detector দিয়ে repository-র ২৩টি package-ই আলাদা bounded group-এ পরীক্ষা করা হয়েছে; প্রত্যেক package group PASS করেছে। তবে পুরো `go test -p 1 -race -count=1 -timeout=90s ./...` একক invocation execution limit-এ শেষ হয়নি। তাই একক full-suite run-কে PASS বলা হচ্ছে না।
- Crypto self-tests: envelope 32, recovery payload 8, Bouncy Castle root signer 20 — মোট 60 checks PASS।
- তিনটি GitHub Actions workflow YAML parse — 3/3 PASS।
- GitHub Actions direct `uses:` references — ৩টি workflow-তেই full 40-character commit SHA-তে pinned।

## কেন Milestone 07 এখনও বন্ধ করা যাচ্ছে না

### 1. Live PostgreSQL runtime অনুপস্থিত

এই execution environment-এ নিচের কোনো executable পাওয়া যায়নি:

- `postgres`
- `initdb`
- `psql`
- `pg_ctl`
- `pg_isready`
- Docker বা Podman

`go test -tags postgres -run '^$' ./...` চালানোর চেষ্টায় `github.com/lib/pq v1.12.3` Go module proxy থেকে download করতে গিয়ে DNS/network error হয়েছে। ফলে প্রকৃত PostgreSQL driver-সহ tagged integration suite চালানো যায়নি। Compile-only shim live driver বা live database test-এর বিকল্প নয়।

### 2. GitHub Actions evidence অনুপস্থিত

Backend workflow-তে তিনটি job আছে:

1. `unit`
2. `postgres-integration` — `postgres:18.7-bookworm` service image-সহ
3. `five-process-mtls` — isolated database provisioning, migration, runtime grants এবং process acceptance

Workflow YAML ও action SHA pins source-level-এ যাচাই হয়েছে; কিন্তু এই pass-এর পরিবর্তন GitHub-এ push করা হয়নি এবং workflow dispatch/run-এর result পাওয়া যায়নি। Connector-এর উপলব্ধ action-এ workflow dispatch endpoint নেই; পূর্বে repository write operation-এ `403 Resource not accessible by integration` পাওয়া গিয়েছিল।

## Milestone 07 close করার বাধ্যতামূলক evidence

নিচের তিনটি CI job একই commit-এ PASS না হওয়া পর্যন্ত Milestone 07 **NOT PASSED** থাকবে:

- [ ] Unit, formatting, vet, race এবং Python contract checks
- [ ] PostgreSQL 18.7 integration: migrations, API persistence/startup/readiness, চারটি service-এর runtime role/ACL negative tests
- [ ] Five-process mTLS acceptance: provisioner, চারটি isolated database, signed bootstrap/idempotent retry এবং negative certificate/TLS checks

## পরবর্তী runbook

`docs/MILESTONE_07_CI_HANDOFF_RUNBOOK_2026-12-16_BN.md`-এ Docker-enabled runner বা GitHub Actions-এ শেষ acceptance gate চালানোর ধাপ দেওয়া আছে।

**চূড়ান্ত সিদ্ধান্ত:** Source implementation ও non-live verification উল্লেখযোগ্যভাবে প্রস্তুত; কিন্তু বাস্তব PostgreSQL persistence, migrations, ACL handoff এবং multi-process mTLS এখনও external runtime evidence-এর অপেক্ষায়। Milestone 07 বন্ধ করা হয়নি।
