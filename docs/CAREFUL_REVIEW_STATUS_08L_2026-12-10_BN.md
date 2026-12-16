# KEEL — Careful Review Closeout: 08L Client-verifiable Anchor Receipts

তারিখ: ১০ ডিসেম্বর ২০২৬  
Canonical source: Milestone 07D + Milestone 08K + Milestone 08L durable Merkle transparency.

## এই review-এ কী যাচাই ও সংশোধন হয়েছে

1. PostgreSQL `TIMESTAMPTZ` precision-এর সঙ্গে signed tree-head timestamp canonicalization মেলানো হয়েছে (UTC microsecond precision) যাতে reload-এর পরে signature payload বদলে না যায়।
2. Checkpoint ও append-এর database lock order এক করা হয়েছে: global Merkle state আগে, account row পরে।
3. Witness database এক log ID এবং এক active Witness public key-এর সঙ্গে bind করা হয়েছে; ভুল log/key দিয়ে একই global event tables reuse করলে startup fail-closed হয়।
4. Legacy Witness event backfill unbounded in-memory history load না করে ২৫৬-entry keyset batches ব্যবহার করে; partial বা contradictory state স্বয়ংক্রিয়ভাবে repair করা হয় না।
5. Client-facing external anchor receipt V2-তে request-এর fresh ৩২-byte nonce এবং exact Witness-signed tree-head digest bind হয়। Tree-head, inclusion ও consistency HTTP read endpoint-এ canonical nonce বাধ্যতামূলক।
6. Inclusion/consistency response-এ historical target head, latest globally anchored head, fresh anchor receipt এবং target-to-anchor consistency proof পৃথকভাবে ফেরত আসে।
7. HTTP regression test এখন size-1 historical proof চায়, অথচ external anchor size-2 head ধরে রাখে; historical inclusion/consistency proof, দুইটি Witness-signed head, nonce-bound anchor receipt এবং size-1 → size-2 consistency proof independently verify হয়।

## Local verification evidence

Canonical working tree-তে শেষ source change-এর পর `bash tools/verify-local.sh` সম্পূর্ণ পাস করেছে:

- সব Go unit tests;
- সব Go package-এর sequential race detector;
- `go vet`;
- development API build;
- ৬০টি cryptographic self-test (32 + 8 + 20);
- তিনটি GitHub Actions workflow-এর full-SHA pin audit.

Freshly extracted archive-এও Go unit tests, sequential race tests, vet, development build এবং ৬০টি crypto checks পাস করেছে। Extracted archive-এর pin audit আলাদাভাবে পাস করেছে; তিনটি workflow YAML-ও parse হয়েছে। Fresh-extract-এ পুরো aggregate verification command-এর একটি retry runner timeout-এ শেষ pin-audit stage-এ থেমেছিল; সেই stage এককভাবে rerun করে পাস করা হয়েছে।

PostgreSQL-tagged code ও integration-test source `go test -tags postgres -run '^$' ./...` দিয়ে compile-only পরীক্ষা করা হয়েছে, সাময়িক local placeholder `github.com/lib/pq` package দিয়ে। এটি actual lib/pq build বা database integration নয়। পরীক্ষার পরে `backend/go.mod` ও `backend/go.sum` original SHA-256-এ ফিরেছে।

## যা এই পরিবেশে বাস্তবে verify করা যায়নি

- Live PostgreSQL migration, >256-event backfill, concurrent write, restart, proof-serving এবং full snapshot rollback tests. এই runner-এ Docker, Podman, `psql`, `postgres` ও `pg_ctl` নেই; `proxy.golang.org`-এর DNS-ও `github.com/lib/pq` resolve করতে পারেনি।
- Independent production global-anchor service/adapter, durable remote CAS, separate admin/cloud/backup failure domain, KMS/HSM এবং key rotation.
- Android Gradle/JUnit, physical Android Keystore, pinned-key client, rollback-resistant last-head persistence, direct Witness API.
- Independent monitors/gossip, multi-Witness split-view detection, external security audit.
- Public read endpoint-এর client authentication, production abuse/DoS policy এবং public leaf metadata privacy review.
- GitHub CI execution or source push. The connected GitHub integration previously returned HTTP 403 for repository writes; no source commit/branch/PR was created.

## Status

**08L: source-implemented and locally tested; PostgreSQL/live deployment remains unverified.**

The only in-tree `TransparencyTreeAnchor` implementation is process-local memory reference code. It is not a production anti-rollback service. Do not claim production rollback resistance, split-view protection, full Certificate Transparency v2 interoperability, end-to-end encrypted messaging or production readiness from this source state.
