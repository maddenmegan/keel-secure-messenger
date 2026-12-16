# KEEL — Milestone 08L: Durable Witness Transparency & Consistency

**তারিখ:** ১০ ডিসেম্বর ২০২৬ (সর্বশেষ careful-review update)  
**অবস্থা:** Merkle core, PostgreSQL durable-log source, proof API, global tree-head anchor contract, database instance binding এবং bounded legacy backfill source তৈরি ও locally verified। **Live PostgreSQL verification, production external-anchor adapter/deployment এবং Android integration এখনো বাকি।**  
**Canonical base:** merged Milestone 07D source + 08K Witness slice + 08L extension.

## ১. 08L-এর নিরাপত্তা-উদ্দেশ্য

08K-এর per-account `MonotonicAnchor` একটি account-এর Recovery Envelope version/digest rollback শনাক্ত করার জন্য। সেটি পুরো Witness transparency log-এর global Merkle root ধরে রাখে না। 08L-এ আলাদা global tree-head anchor প্রয়োজন, কারণ account-level anchor দিয়ে global log fork, stale signed tree-head replay বা database snapshot rollback সম্পূর্ণভাবে শনাক্ত করা যায় না।

08L-এর কাজ হলো append-only public event log, signed tree-head, inclusion proof এবং consistency proof তৈরি করা; এরপর independently operated external authority-তে সর্বশেষ global tree-head ধরে রাখা।

## ২. Canonical transparency leaves

`backend/internal/recoverywitness/merkle_events.go`-তে versioned binary leaf encoding আছে। Leaf-এ থাকে:

- monotonically allocated Witness event sequence;
- UTC event timestamp;
- event type;
- opaque account ID এবং root-registration event ID;
- root-attestation digest অথবা Recovery Envelope payload digest ও key version.

Leaf-এ Recovery Secret, root private key, device private key, plaintext message, envelope ciphertext বা phone number রাখা হয় না। তবে opaque account ID, event type, digest ও সময়ের সমন্বয় user activity correlation করতে পারে। Public API চালুর আগে privacy/data-minimisation review, retention policy ও abuse controls অনুমোদন বাধ্যতামূলক।

## ৩. Durable PostgreSQL Merkle log

`backend/internal/witnessmerkle/sql.go`-এর `SQLLog` এবং `MigrateSQLWitness` schema v2 নিচের data durableভাবে রাখে:

- `keel_witness_merkle_state` — log size ও current root;
- `keel_witness_merkle_leaves` — ordered canonical event leaves;
- `keel_witness_merkle_nodes` — perfect subtree node hashes;
- `keel_witness_merkle_frontier` — compact append frontier;
- `keel_witness_merkle_heads` — historical signed tree heads.

একটি নতুন Witness event এবং তার Merkle leaf/node/frontier/head update একই SQL transaction-এ commit হয়। Append-এর আগে global Merkle state row lock নেওয়া হয়; তারপর account-level lock/row operation হয়। এতে আলাদা account-এর concurrent write-এর মধ্যেও event-sequence order ও Merkle leaf order একই থাকে।

### ৩.১ Backfill ও upgrade safety

পুরোনো v1 Witness database-এ account/event rows থাকলে v2 Merkle store সম্পূর্ণ empty অবস্থায় history backfill হয়। Backfill:

- event sequence অনুযায়ী keyset pagination ব্যবহার করে;
- একবারে সর্বোচ্চ ২৫৬টি historical event memory-তে রাখে;
- event row ও leaf/node/frontier/head append একই upgrade transaction-এ করে;
- event count, leaf count, tree size ও stored state মিলিয়ে দেখে;
- partial বা contradictory Merkle state পেলে destructive repair না করে fail-closed হয়।

Backfill চলাকালে global Merkle row lock ধরে রাখা হয়। Migration-এর আগে পুরোনো v1 Witness writer-কে drain/stop করতে হবে, কারণ পুরোনো writer নতুন lock protocol জানে না।

## ৪. Single-log/single-key database binding

Witness event/account tables log ID দিয়ে partition করা নয়। তাই schema v3-তে `keel_witness_instance` singleton binding যোগ হয়েছে। প্রথম startup-এ database ঠিক একটি `log_id`, Witness key ID এবং Witness public key-এর সঙ্গে bind হয়। পরবর্তীতে অন্য log বা অন্য signing key দিয়ে একই database চালু করতে গেলে fail-closed হয়।

একটি dedicated Witness database-এ একটি log ও একটি active Witness signing key-ই সমর্থিত। Key rotation আলাদা, reviewed migration/ceremony, key-set overlap এবং client trust-policy update ছাড়া করা যাবে না।

## ৫. Signed heads, external anchor ও proof API

প্রতি append-এ Ed25519 signed tree-head তৈরি ও historicalভাবে সংরক্ষিত হয়। Timestamp signing-এর আগে UTC microsecond precision-এ canonicalize করা হয়, কারণ PostgreSQL `TIMESTAMPTZ` nanosecond precision সংরক্ষণ করে না। এতে persist/reload-এর পর signature payload অপরিবর্তিত থাকে।

`TransparencyTreeAnchor` নামে global anchor interface যোগ হয়েছে। এটি 08K-এর per-account `MonotonicAnchor` থেকে আলাদা। Contract-এ:

- external anchor-কে Witness log ID, key ID এবং public key pin করতে হবে;
- compare-and-swap দিয়ে expected previous tree head যাচাই করতে হবে;
- next signed tree head-এর Witness signature যাচাই করতে হবে;
- consistency proof দিয়ে আগের tree head নতুন head-এর prefix কি না যাচাই করতে হবে;
- exact retry idempotent হতে হবে;
- local database externally anchored head-এর পিছনে বা fork-এ থাকলে Witness fail-closed হবে;
- anchor unavailable হলে fresh head/checkpoint দেওয়া যাবে না।

এই 08L core implementation-এর পাশাপাশি ১১ ডিসেম্বর ২০২৬-এ `backend/internal/treeanchor` নামে standalone external Global Anchor service source যোগ হয়েছে। এতে আলাদা Ed25519 signer, PostgreSQL state/history schema, serializable CAS, append-only trigger-protected history, startup history audit, TLS 1.3/mTLS HTTP API, HTTPS client adapter এবং session advisory singleton lock আছে। তবে command এখন development-only; live PostgreSQL execution হয়নি; `cmd/api` এখনও remote HTTPClient-কে SQLWitness-এ inject করে না; বাস্তব independent cloud/admin/backup deployment নেই। `MemoryTransparencyTreeAnchor` কেবল test/development reference। বিস্তারিত `docs/MILESTONE_08L_EXTERNAL_GLOBAL_ANCHOR_BN.md` ও `docs/WITNESS_GLOBAL_ANCHOR_RUNBOOK_BN.md`-এ।

HTTP read API প্রতিটি request-এ client-generated ৩২-বাইট nonce বাধ্যতামূলক করে:

| Endpoint | কাজ |
|---|---|
| `GET /v1/tree-head?nonce=...` | fresh nonce-bound anchor receipt-সহ সর্বশেষ signed tree-head |
| `GET /v1/proofs/inclusion?tree_size=N&leaf_index=I&nonce=...` | inclusion proof, latest anchored head ও target-to-anchor consistency proof |
| `GET /v1/proofs/consistency?old_size=A&new_size=B&nonce=...` | requested consistency proof এবং requested-new-to-anchor proof |

External anchor response receipt V2-তে client nonce, exact Witness tree-head digest, log/key IDs, root, size, monotonic sequence ও anchor timestamp sign করে। Client-কে Witness ও anchor public key আলাদাভাবে pin করতে হবে; returned nonce মিলিয়ে উভয় signature এবং inclusion/consistency proofs যাচাই করতে হবে। Client-এর সর্বশেষ accepted sequence/tree head rollback-resistant storage-এ রাখতে হবে। SQLWitness fresh receipt-কে just-reconciled receipt-এর সঙ্গে sequence এবং Merkle consistency transition দিয়ে মিলিয়ে দেখে। Standalone Anchor HTTP client adapter source-এ আছে, কিন্তু `cmd/api` bootstrap-এ এখনো wired হয়নি।

Nonce-bound receipt পুরোনো signed receipt replay ঠেকায়, কিন্তু client-side persisted checkpoint rollback বা split-view একা ঠেকায় না। এজন্য independent monitors/gossip এবং multi-Witness comparison এখনো প্রয়োজন। Memory/File reference state বা anchor unavailable হলে transparency API 503/fail-closed দেয়। Read endpoints-এ এখনো end-user/client authentication নেই; TLS, rate limit ও `no-store` থাকলেও public rollout-এর আগে privacy, access policy, abuse/DoS এবং metadata exposure review প্রয়োজন। বিস্তারিত JSON contract `docs/WITNESS_TRANSPARENCY_API_V1.md`-এ রয়েছে।

## ৬. Careful code review-এ পাওয়া ও ঠিক করা বিষয়

1. **Global rollback boundary:** account-level anchor একা global Merkle tree-head rollback ঠেকায় না। আলাদা `TransparencyTreeAnchor` contract বাধ্যতামূলক করা হয়েছে; SQLWitness readiness, append reconciliation ও proof serving সেটি ছাড়া সফল হয় না। Production adapter এখনো নেই।
2. **PostgreSQL timestamp precision:** signed tree-head timestamp microsecond precision-এ canonicalize করা হয়েছে; regression test যোগ হয়েছে।
3. **Potential DB deadlock:** checkpoint flow এখন global Merkle state row `FOR SHARE` lock করার পর account row lock করে। Append flow-ও global row lock-এর পর account lock করে; lock order এক করা হয়েছে।
4. **Wrong database reuse:** schema v3 এক database-কে এক log ID ও এক Witness key-তে bind করে।
5. **Large history memory use:** legacy event backfill unbounded slice-এর বদলে ২৫৬-entry keyset batches ব্যবহার করে।
6. **Upgrade race:** production upgrade-এর আগে পুরোনো v1 writer drain/stop করার নির্দেশনা যোগ হয়েছে।

## ৭. Local verification

সর্বশেষ working source-এ চালানো হয়েছে:

- `go test ./...` — Passed.
- প্রতিটি Go package sequential race detector (`go test -race -count=1 -timeout=90s <package>`) — Passed.
- `go vet ./...` — Passed.
- Default development API build — Passed.
- Crypto self-tests — ৬০টি check Passed (32 Recovery/Device Envelope, 8 Root Recovery Payload, 20 Ed25519 signer).
- GitHub Actions full-SHA pin audit — ৩টি workflow Passed.
- Merkle inclusion/consistency property tests এবং signed-head timestamp precision test — Passed.
- Global anchor reference tests: CAS, idempotency, consistency, stale/fork/rollback/tampering reject, outage fail-closed and nonce-bound receipt replay rejection — Passed.
- HTTP transparency tests: all read endpoints require a fresh canonical client nonce; independently signed anchor receipt is returned and verifies with the pinned anchor/Witness keys — Passed. The HTTP regression suite also requests inclusion/consistency proofs at historical tree size 1 while the independent anchor is already at size 2, then verifies both signed heads, the receipt-to-latest-head binding, and the historical-to-anchor consistency proof — Passed.
- PostgreSQL-tagged source compile-only — সাময়িক local placeholder `github.com/lib/pq` package দিয়ে Passed; এটি real driver test নয়।
- PostgreSQL-tagged integration test source-এ ২৫৬-entry batch ছাড়িয়ে legacy backfill, restart/proof, DB rollback ও anchor behavior-এর test case যোগ আছে; এগুলো বাস্তব PostgreSQL ছাড়া execute হয়নি।

**বাস্তব PostgreSQL verification হয়নি:** এই execution environment-এ PostgreSQL, Docker/Podman, `psql` বা `postgres` binary নেই। `github.com/lib/pq` download-এর সময় `proxy.golang.org` DNS ব্যর্থ হয়েছে। তাই migration, batch backfill, concurrent append, restart, proof API এবং rollback integration live database-এ Passed বলা যাচ্ছে না।

Android Gradle build, exact Maven dependency resolution, physical Android Keystore test, KMS/HSM integration ও Android direct-to-Witness client-ও এখনো চালানো হয়নি।

## ৮. Remaining acceptance gates

- [ ] Real external `TransparencyTreeAnchor` service/storage with independent admin, cloud, credentials and backup failure domains.
- [ ] Anchor's durable CAS implementation, authenticated transport, Witness public-key pinning and signing/rotation procedure.
- [ ] Independent anchor API must implement nonce-bound fresh receipts; clients must pin the anchor key and securely persist accepted sequence/head state.
- [ ] Live PostgreSQL 18.7 migration v1→v2→v3, bounded backfill over 256 events, append concurrency, restart and full database snapshot rollback integration tests.
- [ ] Production Witness database/runtime roles, migration-only credentials, TLS and backup/restore drills.
- [ ] Independent monitors, multi-Witness comparison and tree-head gossip to expose split views.
- [ ] Android pinned Witness key-set, encrypted last-accepted tree-head persistence and direct inclusion/consistency verification.
- [ ] Public leaf metadata privacy review, authenticated API/access policy, rate limits and abuse/DoS review.
- [ ] External cryptographic/application-security audit.

08L is a substantial source implementation, not a deployed production transparency network. Do not claim full Certificate Transparency v2 interoperability, universal rollback resistance, split-view prevention or production anti-rollback until independent anchor/monitors and Android verification are implemented, deployed and tested.
