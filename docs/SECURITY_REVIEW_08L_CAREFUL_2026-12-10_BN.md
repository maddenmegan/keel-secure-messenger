# KEEL — 08L Careful Security Review (10 December 2026)

## Scope

Review target: canonical 07D source merged with 08K and 08L; focus on Witness SQL transaction ordering, global transparency rollback behavior, database identity and history backfill. This is an engineering review, not an independent penetration test or cryptographic audit.

## Findings and dispositions

### 1. Per-account rollback anchor did not cover the global Merkle head

**Finding:** A database could restore an older, validly signed global tree head while the per-account recovery anchor remained current. A new client without a locally persisted prior tree head could be shown a stale signed head.

**Change:** Introduced a separate `TransparencyTreeAnchor` contract. `SQLWitness.Ready`, append reconciliation, checkpoint issuance and proof-serving paths reconcile against it. Historical tree sizes are returned only after proof that they are prefixes of the externally anchored head. The anchor API contract requires pinned Witness key, compare-and-swap, signature verification, consistency proof verification and idempotent retry.

**Residual risk:** Only `MemoryTransparencyTreeAnchor` exists in this source tree. It is process-local and not production-secure. No independent remote anchor or durable external implementation is deployed. Global rollback protection remains incomplete until a separately operated implementation is live.

### 2. Signed tree-head timestamp precision mismatch

**Finding:** A tree head could be signed using nanosecond `time.Time` and later persisted through PostgreSQL `TIMESTAMPTZ`, which stores microsecond precision. Reloading could therefore change the canonical signed payload and invalidate the signature.

**Change:** `SignTreeHead` converts timestamp to UTC and truncates to microseconds before signing. A regression test covers the exact canonicalization rule.

### 3. Checkpoint/append lock-order inversion

**Finding:** Checkpoint issuance could lock an account row and then touch the global tree state while append locked the global tree state before the account row. Under concurrency, this creates a potential deadlock cycle.

**Change:** Checkpoint now takes the global Merkle state `FOR SHARE` before the account row. Append and registration paths take the global state lock before account locks. The global-anchor reconciliation inside the checkpoint transaction is read-only and does not reacquire the global state row.

**Residual risk:** The PostgreSQL lock behavior still requires execution against a real supported PostgreSQL server under concurrent load. The integration test is present but not live-run in this environment.

### 4. One database could be accidentally reused for multiple log IDs or keys

**Finding:** Account/event tables were global, while some Merkle tables carried a `log_id`. Reusing the same DB for a second log or silently replacing the signing key could mix event history or make historical tree heads unverifiable.

**Change:** Witness schema migration v3 adds a singleton `keel_witness_instance` binding to exactly one `log_id`, Witness key ID and Witness public key. Startup verifies this binding and fails closed on a mismatch.

**Residual risk:** In-place Witness key rotation is not supported. A separate reviewed key-rotation migration/ceremony and versioned client trust-set transition are required.

### 5. Legacy Merkle backfill loaded all events into memory

**Finding:** The initial backfill allocated a slice sized to the full event count. A large Witness history could create memory pressure or OOM during upgrade.

**Change:** Backfill now reads keyset-paginated batches of at most 256 events, closes the result set before performing Merkle writes, enforces strictly increasing event sequence, and verifies total inserted event count. It holds the global tree-state transaction lock while backfilling so current writers cannot interleave new events. Production upgrade procedure now requires draining/stopping old v1 writers first.

**Residual risk:** The transaction may remain open for the whole backfill and could be long for a very large history. Live PostgreSQL timing, WAL/lock impact and operational maintenance-window behavior still need measurement.

## Verification performed

- Focused tests: recoverywitness, witnessmerkle, witnesshttp, database, httpapi and migrations packages passed.
- HTTP contract tests verify that the tree-head, inclusion and consistency read endpoints require a client nonce and return independently signed nonce-bound anchor receipts; wrong-nonce receipt replay is rejected. A separate size-1 historical proof against a size-2 latest anchor verifies the returned historical head, latest anchored head, and connecting consistency proof independently.
- Full `bash tools/verify-local.sh` passed: unit tests, sequential package race tests, vet, development API build, 60 cryptographic self-tests and full-SHA pin audit for three workflows.
- PostgreSQL-tagged source compile-only passed using a temporary blank local `github.com/lib/pq` replacement. This validates Go compilation of test code but does not validate the real driver or database behavior.
- The tagged integration test now includes a legacy history larger than one 256-event batch and proof verification after backfill.

## Not verified

- Real PostgreSQL 18.7 migration/backfill/locking/concurrency/restart/rollback.
- Real `lib/pq` tagged build (module download blocked by DNS).
- External anchor implementation, separate administration/backup domain and outage drills.
- KMS/HSM, key rotation, monitors/gossip and Android direct-to-Witness client.
- Android Gradle build/physical-device testing or an independent security audit.

## Engineering decision

Keep 08L in **source-implemented / local-tests-passed / live-DB-unverified** state. Do not claim production anti-rollback, split-view protection, full Certificate Transparency compatibility or end-to-end encrypted messaging from this work.


### 6. Server-only global-anchor verification did not give clients an independently verifiable receipt

**Finding:** A SQLWitness could confirm that a global anchor had accepted a head internally, while the HTTP response exposed only a Witness-signed head. A client could not independently verify that the separate anchor had attested to that exact head.

**Change:** `AnchoredTreeHead` now carries a separately signed anchor receipt binding the full Witness-signed tree-head digest, log/key IDs, root, size, sequence and anchor time. The HTTP tree-head and proof endpoints return this receipt plus the latest anchored head and any required consistency proof. Client verification uses independently pinned Witness and anchor keys.

### 7. A valid old anchor receipt could be replayed to a first-time client

**Finding:** An anchor receipt with a valid signature is not necessarily fresh. A first-time client without a persisted previous checkpoint could accept an older valid receipt if a proxy replayed it.

**Change:** The receipt format is versioned to V2 and binds a client-generated 32-byte nonce. All HTTP transparency GET endpoints require a canonical base64url nonce. The anchor must sign a fresh response for that nonce, and client verification checks the exact returned nonce. SQLWitness also checks the fresh receipt against the just-reconciled base sequence/head and a Merkle consistency transition.

**Residual risk:** The in-repository anchor implementation remains process-local test/development code. No production remote anchor service or key custody is deployed. Clients must also persist the last accepted sequence/head in rollback-resistant local storage; a nonce alone cannot repair client-side state rollback or detect split views across isolated clients. Independent monitors/gossip or multi-Witness comparison remain necessary.


### 8. Historical proof head and latest anchor head must be distinct and connected

**Finding:** A one-leaf test fixture returned the same tree head for the requested proof and the latest externally anchored head. That could allow response assembly to regress unnoticed if the anchor receipt were accidentally bound to the historical proof head rather than the latest anchored head.

**Change:** The HTTP contract test now builds a two-leaf log, requests an inclusion/consistency proof against the historical size-1 head, and separately anchors the size-2 head. It verifies the historical Witness signature and inclusion/consistency proof, the latest Witness signature, the nonce-bound external receipt against the size-2 head, and the consistency proof from size 1 to the externally anchored size 2. This directly tests the response shape required when clients request older proof snapshots.

**Residual risk:** This is an HTTP contract/reference-anchor test, not a live SQLWitness/PostgreSQL or production remote-anchor integration test.
