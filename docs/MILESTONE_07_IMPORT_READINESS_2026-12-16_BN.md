# KEEL — Milestone 07 Import Readiness (১৬ ডিসেম্বর ২০২৬)

## সিদ্ধান্ত

**Milestone 07 — IN PROGRESS / NOT PASSED.** এই pass-এ audited source snapshot-এর packaging hygiene পুনরায় যাচাই, local source-level verification পুনরাবৃত্তি এবং GitHub acceptance-tracking issue তৈরি করা হয়েছে। Live PostgreSQL ও five-process mTLS acceptance এখনো অনুপস্থিত।

## Packaging correction

আগের final-gate archive-এ `tools/__pycache__/`-এর দুটি `.pyc` artifact পাওয়া যায়, যদিও `.gitignore`-এ Python cache exclusion ছিল। এগুলো source delivery-র অংশ নয়; clean import candidate থেকে সম্পূর্ণ `__pycache__` directory বাদ দেওয়া হয়েছে। নতুন archive-এ 277টি regular source/document file রয়েছে। Archive path traversal, symlink/hardlink/device entry এবং secret-like filename scan-এ কোনো ফল পাওয়া যায়নি।

## এই pass-এ পুনরায় চালানো verification

- `tools/test_mtls_fixture_generator.py`: 8/8 PASS.
- `tools/test_mtls_db_provisioner.py`: PASS.
- `tools/test_mtls_database_url_policy.py`: 7/7 PASS.
- `tools/test_mtls_gate_preflight.py`: 7/7 PASS.
- `tools/test_postgres_acl_isolation.py`: 4/4 PASS.
- Backend `GOPROXY=off GOSUMDB=off go test -count=1 ./...`: PASS.
- Backend `go vet ./...`: PASS.
- Backend `go build ./cmd/...`: PASS.
- Backend `gofmt` check: PASS.
- Shell syntax checks: PASS.
- All three workflow YAML files parse: PASS.
- GitHub Actions direct dependency SHA-pin audit: PASS.

Full serial backend race command `go test -p 1 -race -count=1 -timeout=90s ./...` এই environment-এর execution limit-এ শেষ হয়নি; একে PASS বলা হচ্ছে না।

## GitHub state

- GitHub App installation এখন `maddenmegan/keel-secure-messenger` repository-তে দৃশ্যমান; repository permissions payload-এ push permission দেখা গেছে।
- Connector দিয়ে Milestone 07 tracking issue #1 তৈরি ও সংশোধন সফল হয়েছে: https://github.com/maddenmegan/keel-secure-messenger/issues/1
- `main`-এ এখনো কেবল `Initial commit` (SHA `a7f99e1d494c8eea645ee914d6abb7f5db9a5576`) আছে।
- Latest audited source snapshot এখনো GitHub-এ import/push হয়নি; কোনো source branch, PR বা Actions run তৈরি হয়নি।
- উপলব্ধ GitHub connector write operations issue/file/blob/tree primitives দেয়, কিন্তু current execution tools-এ container থেকে extracted 277-file tree সরাসরি batch-upload করার file-transfer bridge নেই। `create_blob`-এর জন্য প্রতিটি file-এর content পৃথকভাবে পাঠাতে হয়; container file path নিজে থেকে GitHub content হিসেবে গ্রহণ করে না। তাই অসম্পূর্ণ বা কেবল manifest-সম্বলিত commit তৈরি করা হয়নি।

## Live acceptance blockers

এই execution environment-এ `docker`, `podman`, `psql`, `postgres`, `initdb` এবং `gradle` অনুপস্থিত। ফলে বাস্তব PostgreSQL 18.7 provisioning/migrations/ACL/integration এবং five-process mTLS gate এখানে চালানো যায়নি। GitHub-এ source import ও workflow execution-ও এখনো হয়নি।

## পরবর্তী সুনির্দিষ্ট ধাপ

1. Clean import candidate-টি dedicated branch-এ সম্পূর্ণভাবে import করতে হবে; `main` force-push করা যাবে না।
2. Source উপস্থিত হলে backend unit/race jobs চালাতে হবে।
3. PostgreSQL 18.7 integration, চারটি database/runtime-role ACL, এবং five-process mTLS jobs-এর live ফলাফল সংগ্রহ করতে হবে।
4. API PostgreSQL durability-এর জন্য PostgreSQL-backed integration evidence আলাদাভাবে যাচাই করতে হবে; five-process harness-এর in-memory API mode একা যথেষ্ট নয়।
5. সব acceptance evidence সফল না হওয়া পর্যন্ত Milestone 07 বন্ধ করা যাবে না।
