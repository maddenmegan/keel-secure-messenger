# KEEL Milestone 07 — Final CI Handoff Runbook

এই runbook কেবল Milestone 07-এর বাকি live acceptance evidence সংগ্রহের জন্য। Production deployment নির্দেশনা নয়।

## A. GitHub Actions-এ

1. এই source snapshot-এর পরিবর্তনগুলো `maddenmegan/keel-secure-messenger` repository-র একটি branch-এ commit/push করতে হবে।
2. `.github/workflows/backend.yml` repository-তে আছে কি না নিশ্চিত করতে হবে।
3. `Backend checks` workflow চালাতে হবে—`workflow_dispatch` ব্যবহার করা যায়, অথবা matching paths-এ push/pull request করলে workflow স্বয়ংক্রিয়ভাবে trigger হবে।
4. একই commit-এর তিনটি job-ই PASS হতে হবে: `unit`, `postgres-integration`, `five-process-mtls`।
5. Workflow run URL, commit SHA এবং job summaries সংরক্ষণ করতে হবে; তারপরই Milestone 07 status `PASSED` বিবেচনা করা যাবে।

## B. Docker-enabled Linux runner-এ PostgreSQL integration

Repository root থেকে:

```bash
docker compose -f compose.postgres-test.yaml up -d --wait

cd backend
export KEEL_TEST_DATABASE_URL='postgres://keel:keel_local_test_only@127.0.0.1:55432/keel_test?sslmode=disable'
go test -p 1 -tags postgres -count=1 ./...
go test -p 1 -tags postgres -race -count=1 -timeout=180s ./...
unset KEEL_TEST_DATABASE_URL
cd ..

docker compose -f compose.postgres-test.yaml down -v
```

এটি tagged integration tests-এর disposable local database। এতে five-process mTLS gate provisioner আলাদাভাবে চালাতে হবে; সেটির জন্য repository workflow-ই সবচেয়ে নির্ভরযোগ্য পথ।

## C. Five-process mTLS gate

CI workflow-র `five-process-mtls` job-এ যে ধাপগুলো আছে, সেগুলো ক্রমানুসারে চালাতে হবে:

1. PostgreSQL 18.7 service ready হওয়া।
2. `tools/generate-mtls-test-fixtures.py` দিয়ে disposable PKI/signing fixtures তৈরি।
3. `tools/provision-mtls-test-databases.sh` দিয়ে চারটি database, পৃথক migration-owner/runtime role, migrations ও scoped grants তৈরি।
4. `tools/run-mtls-process-gate.sh` দিয়ে Enrollment Authority, Witness, Account Anchor, Global Tree Anchor এবং API-সহ acceptance flow চালানো।
5. সব positive ও negative identity/TLS/bootstrap assertion PASS হওয়া।

Provisioner-এর admin URL loopback-only এবং password-free হতে হবে। CI-তে password `PGPASSWORD` হিসেবে কেবল provisioner process-কে input দিতে হবে; provisioner নিজেই child process চালানোর আগে সেটি unset করে। Runtime env file ও fixture directory secret হিসেবে বিবেচনা করতে হবে এবং logs/artifacts-এ প্রকাশ করা যাবে না।

## D. Pass criteria

- কোনো skipped/ignored PostgreSQL integration test নয়।
- কোনো missing database driver বা connection fallback নয়।
- চারটি database migration সফল।
- Runtime roles ownership, database privileges, schema/table/column grants—সব verifier পাস করে।
- API database startup failure-এ fail-closed এবং `/readyz` database health প্রতিফলিত করে।
- Five-process mTLS positive path এবং negative identity/TLS tests পাস করে।
- একই commit-এর তিনটি GitHub Actions job সবুজ।

এই প্রমাণ না পাওয়া পর্যন্ত Milestone 07 বন্ধ নয়।
