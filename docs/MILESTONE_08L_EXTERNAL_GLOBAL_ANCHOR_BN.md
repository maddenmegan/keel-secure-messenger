# Milestone 08L — External Global Transparency Anchor

**Review date:** 2026-12-11  
**Status:** Development implementation and isolated tests added; PostgreSQL runtime acceptance and KEEL API integration remain blocked.  
**Production status:** Not production-ready.

## 1. কেন আলাদা Anchor service দরকার

Witness-এর PostgreSQL database এবং Witness process—দুটিই যদি একই administrator, credential, backup বা infrastructure failure domain-এ থাকে, database rollback বা privileged rewrite থেকে global Merkle history-কে নিরপেক্ষভাবে রক্ষা করা যায় না। তাই global tree-এর monotonic state Witness-এর বাইরে আরেকটি operator-controlled service-এ রাখতে হবে।

এই slice-এ নতুন `backend/internal/treeanchor` package এবং দুটি command যোগ হয়েছে:

- `backend/cmd/tree-anchor` — standalone Anchor HTTPS/mTLS server।
- `backend/cmd/tree-anchor-migrate` — Anchor-এর নিজস্ব PostgreSQL schema migration command।

এগুলো Witness-এর `TransparencyTreeAnchor` interface-এর জন্য reference service/client implementation। বাস্তবে আলাদা PostgreSQL cluster, administrator, runtime credential, backup ও signing-key boundary operator-কে তৈরি করতে হবে; code একা physical independence নিশ্চিত করতে পারে না।

## 2. Implemented code

### Service trust checks

- Anchor-এর নিজস্ব Ed25519 signing key এবং key ID।
- Witness public key/key ID এবং log ID-র immutable binding।
- Witness-signed tree-head-এর signature ও exact digest যাচাই।
- পুরোনো head থেকে নতুন head পর্যন্ত Merkle consistency proof Anchor নিজে যাচাই করে।
- Expected receipt-ভিত্তিক compare-and-swap (CAS); stale request, fork ও binding mismatch fail closed।
- Lost HTTP response-এর পর একই exact head-এর retry idempotent।
- Anchor clock পুরোনো durable `anchored_at`-এর পেছনে গেলে read/advance বন্ধ।
- Signer call mutex দিয়ে serialize করা হয়; HSM বা remote signer concurrency assumptions পরে আলাদাভাবে যাচাই করতে হবে।

### Durable SQL store

Schema v1-এ:

- Singleton current-state row, যা এক log/Witness key/Anchor key-এর সঙ্গে bind করা।
- Append-only history table; update/delete এবং truncate আটকাতে database trigger।
- প্রত্যেক transition-এর Witness signature, Anchor receipt signature, previous tree-head digest এবং Merkle consistency proof রাখা হয়।
- State update ও history append একই serializable transaction-এ commit হয়।
- Schema migration checksum-verified; runtime role migration metadata পরিবর্তন করতে পারে না।
- Runtime role check করে superuser/table owner/owner-role membership/schema creator যেন না হয়; required DML grants থাকতে হবে এবং history/migration metadata mutate করার grant থাকা চলবে না।
- Runtime-এ PostgreSQL session-level advisory singleton lock; lock হারালে server বন্ধ হওয়ার জন্য সর্বোচ্চ ৫ সেকেন্ডে পুনরায় পরীক্ষা করা হয়।

### Startup history audit

- Startup-এর সময় পুরো history keyset pagination-এ 256 row করে পড়া হয়।
- Sequence continuity, previous digest, Witness signature, Anchor signature, receipt-to-head binding এবং প্রতিটি Merkle consistency proof যাচাই হয়।
- শেষে audited latest row এবং singleton current state এক হতে হয়।
- Full audit startup gate; প্রতিটি HTTP request-এ full history scan করা হয় না।

### HTTPS/mTLS API

| Endpoint | কাজ |
|---|---|
| `GET /v1/anchor/ready` | database ও current-state readiness |
| `GET /v1/anchor/current` | বর্তমান signed anchor receipt; `log_id` ও `key_id` লাগে; client challenge-সহ `nonce` ঐচ্ছিকভাবে পাঠানো যায় |
| `POST /v1/anchor/advance` | expected receipt, next Witness tree-head ও consistency proof দিয়ে CAS advance |

Server side:

- TLS 1.3 minimum, required+verified client certificate এবং আলাদা SHA-256 leaf-certificate allowlist।
- `no-store`, strict JSON decoder, request/response size cap, bounded in-flight requests এবং per-request timeout।

Client side:

- HTTPS URL বাধ্যতামূলক, redirect বন্ধ, normal certificate verification বাধ্যতামূলক, mTLS client certificate লাগবে।
- `HTTPClient` recoverywitness-এর `TransparencyTreeAnchor` interface implement করে।

Witness-এর client-facing proof/tree-head API-তে আগের 08L V2 32-byte nonce-bound receipt behavior বহাল আছে। Anchor-এর internal mTLS `current` operation-এর nonce ঐচ্ছিক; Witness-এর ভেতরের reconciliation call existing non-nonce interface ব্যবহার করে। Client-facing replay protection Witness-এর নিজস্ব API contract-এ যাচাই করতে হবে।

## 3. Build/run contract

PostgreSQL driver build tag প্রয়োজন:

```bash
cd backend
go build -tags postgres -o ./bin/keel-anchor ./cmd/tree-anchor
go build -tags postgres -o ./bin/keel-anchor-migrate ./cmd/tree-anchor-migrate
```

Migration command-এর জন্য `KEEL_ANCHOR_MIGRATION_DATABASE_URL`; service-এর জন্য আলাদা `KEEL_ANCHOR_DATABASE_URL` লাগবে। সব environment variable ও SQL grant-এর বিস্তারিত `docs/WITNESS_GLOBAL_ANCHOR_RUNBOOK_BN.md`-এ।

`tree-anchor` runtime command বর্তমানে `KEEL_ENV=development` ছাড়া শুরু হয় না। PKCS#8 PEM file-based signer development/test-এর জন্য; production-এ KMS/HSM signer integration না থাকায় production intentionally blocked। Migration command production database-এ schema install করতে পারে, কিন্তু migration সফল হওয়া মানে service production-ready নয়।

## 4. Verification evidence

এই source slice-এ unit tests আছে:

- Service initialization, fresh nonce, valid advance, consistency proof, idempotent retry।
- Stale CAS, wrong log binding, fork rejection, clock rollback, corrupt current receipt rejection।
- History sequence/digest/proof-chain validation এবং broken chain rejection।
- mTLS success, missing client certificate rejection, trusted-but-not-allowlisted certificate rejection।
- HTTPS-only HTTP client, bounded JSON/request validation, signer file permissions ও symlink rejection।

স্থানীয় test/build ফলাফল `docs/LOCAL_VERIFICATION_08L_EXTERNAL_ANCHOR_2026-12-11.md`-এ। এই environment-এ live PostgreSQL service নেই; তাই SQL migration, advisory lock, role privilege query, transaction isolation এবং crash/restart semantics-এর live acceptance এখনো হয়নি।

## 5. Not implemented / not verified

1. `cmd/api`-তে `treeanchor.HTTPClient` configure করে `SQLWitness`-এর live dependency injection এখনো wired নয়।
2. Real PostgreSQL migration/runtime acceptance, concurrency/failover test এবং backup/restore drill হয়নি।
3. Anchor signing key KMS/HSM-এ নেই; runtime এখন development PEM key ব্যবহার করে এবং production mode নিষিদ্ধ।
4. Witness ও Anchor বাস্তব deployment-এ আলাদা cloud/account/network/admin/backup failure domain-এ নেই।
5. mTLS certificate rotation/revocation automation, operations alerting, immutable external audit export ও distributed rate limiting নেই।
6. Independent transparency monitors, gossip/split-view detection, public witness consistency monitoring নেই।
7. Android client Anchor key pinning, nonce-bound response verification ও rollback-resistant accepted-sequence persistence এখনো সম্পূর্ণ নয়।
8. Anchor key rotation protocol নেই; existing log/key binding বদলালে service fail closed করবে।
9. External independent security audit হয়নি।

**সিদ্ধান্ত:** এটি একটি গুরুত্বপূর্ণ standalone component implementation, কিন্তু KEEL production deployment বা end-to-end security claim করার মতো সম্পূর্ণ system নয়।
