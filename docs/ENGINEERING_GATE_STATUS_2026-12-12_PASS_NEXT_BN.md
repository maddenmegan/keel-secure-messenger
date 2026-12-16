# KEEL — Engineering Gate Status (12 December 2026, follow-up pass)

## এই pass-এর সীমা

এই pass-এ `keel-bootstrap-process-gate-2026-12-12` archive-এর SHA-256 যাচাই করে source পরীক্ষা করা হয়েছে। নতুন production logic পরিবর্তন করা হয়নি; বিদ্যমান test harness, CI wiring ও runtime prerequisites যাচাই করা হয়েছে।

## যাচাইকৃত source ও architecture

- `tools/run-mtls-process-gate.sh` পাঁচটি পৃথক OS process build/start করে: Account Anchor, Global Tree Anchor, Enrollment Authority, Witness ও API।
- Stateful চার service PostgreSQL build tag-এ build হয়; API ইচ্ছাকৃতভাবে ephemeral in-memory test store ব্যবহার করে।
- Harness চারটি outbound mTLS edge-এর readiness chain পরীক্ষা করে, এরপর signed first-device bootstrap এবং exact retry probe চালায়।
- চারটি TLS listener-এ missing client certificate, valid-CA-but-unpinned identity এবং TLS 1.2 rejection যাচাই করার code আছে।
- API-এর memory mode ইচ্ছাকৃত; এই E2E test API PostgreSQL durability পরীক্ষা করে না।
- `.github/workflows/backend.yml`-এ PostgreSQL tagged integration job আছে, কিন্তু পাঁচ-process mTLS harness চালানোর CI job নেই। বর্তমান CI PostgreSQL job একটি `KEEL_TEST_DATABASE_URL`-এ tagged SQL tests চালায়; কিছু package-এ service-specific URL fallback আছে।
- Harness-এর env file ও certificate/key preflight আছে; তবে বাস্তব PKI fixture generator এবং complete disposable multi-database provisioning flow এই archive-এ পাওয়া যায়নি।

## এই pass-এ চালানো পরীক্ষা

| Command | ফলাফল |
|---|---|
| `go test ./...` (backend/) | PASS — সব package |
| `go vet ./...` (backend/) | PASS |
| `go build ./cmd/...` (backend/) | PASS |
| `bash -n tools/run-mtls-process-gate.sh` | PASS |
| `python3 tools/test_mtls_gate_preflight.py` | PASS — 7 tests |
| targeted `go test -race` (bootstrapprotocol, mtls-bootstrap-probe, httpapi, recoverywitness, accountanchor, treeanchor) | PASS |
| `go test -tags postgres -run '^$' ./internal/treeanchor` | BLOCKED — `github.com/lib/pq v1.12.3` download failed because DNS/network unavailable |

এই runtime-এ `docker`, `podman`, `psql`, `postgres` বা `initdb` পাওয়া যায়নি। ফলে PostgreSQL-tagged tests compile/run, live database acceptance, এবং পাঁচ-process mTLS execution করা যায়নি।

## Remote GitHub status

2026-12-12 follow-up pass-এ GitHub API দিয়ে repository commit list পুনরায় পরীক্ষা করা হয়েছে। `main`-এ একটিমাত্র `Initial commit` আছে: `a7f99e1d494c8eea645ee914d6abb7f5db9a5576` (2026-12-09)। KEEL source archive-এর এই পরবর্তী পরিবর্তনগুলো GitHub-এ নেই; কোনো push, branch বা PR এই pass-এ তৈরি করা হয়নি।

## পরবর্তী বাধ্যতামূলক কাজ

1. PostgreSQL-enabled build dependency (`github.com/lib/pq`) CI/cache থেকে resolve করা নিশ্চিত করা।
2. CI-তে PostgreSQL-tagged tests ও চার service-এর পৃথক disposable database/role lifecycle যাচাই করা; বর্তমান single test DB-র table/role isolation স্পষ্টভাবে প্রমাণ করতে হবে।
3. Test-only CA/PKI fixture generator তৈরি ও যাচাই করা; CA, server cert, client cert, fingerprint allowlist এবং negative-test identities reproducible হতে হবে।
4. GitHub Actions-এ dedicated five-process mTLS job যোগ করা, যা fixture generate, DB provision/migrate, harness run এবং logs/artifacts সংরক্ষণ করবে।
5. Harness-এ readiness + bootstrap success/retry-এর বাইরে enrollment failure, invalid signature, duplicate identity, Witness/Anchor checkpoint/receipt persistence এবং restart/replay cases যোগ করা।
6. Real job run-এর ফল না আসা পর্যন্ত gate `IN PROGRESS / NOT PASSED` থাকবে।

## সিদ্ধান্ত

Local non-PostgreSQL Go verification এই pass-এ সফল। PostgreSQL integration ও real multi-process mTLS এখনো প্রমাণিত নয়। Production readiness অনুমোদিত নয়।
