# Recovery Witness durable file log — Milestone 08J

Status: local development / crash-recovery implementation. **Not production anti-rollback protection.**

## Purpose

`backend/internal/recoverywitness.FileWitness` persists the existing Recovery Witness state machine across process restarts without introducing a new third-party dependency. It is a deliberately constrained single-process implementation to test durable append semantics, crash recovery and tamper detection before introducing a separate production Witness service.

It is not the independent production Witness described by the architecture. It must not share a host, filesystem, database administrator, cloud account or deploy credentials with the primary KEEL API in a future production design.

## On-disk format

- Fixed header: `KEEL-WITNESS-LOG-V1\n`.
- Each event is framed as a four-byte big-endian length, a bounded JSON record, and a 32-byte SHA-256 chain hash.
- Records include a monotonically increasing sequence number, previous-record hash, event type, account ID, and event-specific public data.
- Every event is signed using the Witness Ed25519 signing key with domain `KEEL-WITNESS-LOG-RECORD-V1\n`.
- The record hash binds the previous chain hash and exact serialized signed record bytes.
- Replay verifies frame bounds, chain order, event signature, account-root signature, version progression and event semantics before accepting state.

Events are one of:

1. `register_root`: the immutable 32-byte Account Root Public Key registered for an account.
2. `append_envelope`: the canonical signed Recovery Envelope payload and its 64-byte Account Root signature. The payload contains public KDF metadata, salt, nonce and a digest of the ciphertext; it does not contain the ciphertext, Recovery Secret or private key.

## Durability and crash behavior

An accepted event is appended and `fsync`ed before the in-memory state is changed. If a write or sync returns an uncertain error, the current instance is poisoned and refuses further writes; the operator must close and reopen it so startup replay can determine the durable state.

On startup:

- An incomplete final frame (partial length, body or checksum) is truncated to the last fully verified record and the truncation is synced.
- A complete frame with an invalid checksum, event signature, sequence, previous hash or event semantics fails closed. It is not silently skipped or repaired.
- A valid log is replayed from the beginning. The log is capped at 256 MiB and individual records at 64 KiB.

The directory must already exist and have mode `0700` or stricter. The log and lock files use `0600`. `flock` prevents a second process from opening the same path for writing. The single-writer constraint is intentional.

The Witness private key is supplied by the caller; it is not stored in this file. `Close` clears the in-memory private-key byte slice on a best-effort basis. Go cannot guarantee secure erasure of all copies made by the runtime, compiler or garbage collector.

## What this does and does not prove

The signed hash chain provides restart durability and detects accidental corruption or an editor who changes records without the Witness signing key. It does **not** make the file immutable against a machine administrator, provide independent failure domains, or prevent an administrator from truncating the log to an earlier valid signed prefix. An attacker who can restore an earlier whole-file copy may still cause rollback unless clients possess and verify a newer checkpoint from an independent source.

The current implementation also has no HTTP endpoint, authenticated root-registration bootstrap, KMS/HSM, replicated quorum, Merkle inclusion/consistency proofs, key rotation ceremony, checkpoint gossip, monitoring or Android direct-to-Witness client. It therefore remains a development persistence PoC.

## Tests

`file_test.go` verifies:

- root registration and envelope head survive restart;
- same path cannot be opened by a second process;
- directory/file permissions;
- symlink rejection;
- incomplete final-frame recovery without losing earlier committed records;
- complete-record tampering rejection, including an attacker recomputing the unkeyed checksum;
- concurrent identical append linearizability;
- closed-state behavior and best-effort private-key clearing;
- oversized and malformed input rejection.

Run:

```sh
cd backend
go test ./internal/recoverywitness
go test -race ./internal/recoverywitness

# From the repository root, run the full local verification sequence:
./tools/verify-local.sh
```

## Production follow-up gates

1. Replace local file storage with a dedicated durable Witness datastore in a separate administration and failure domain.
2. Use a KMS/HSM-backed Witness signing key and documented key-rotation / recovery procedure.
3. Authenticate initial Account Root registration using a pinned account-bootstrap authority and device proof-of-possession; never expose raw `RegisterAccountRoot` to an unauthenticated endpoint.
4. Add a Merkle transparency log with inclusion and consistency proofs, signed tree heads, external checkpoint anchoring and client gossip or multiple independent witnesses to detect equivocation and whole-log rollback.
5. Add a direct Android Witness client with an embedded/pinned Witness key and fresh random nonce.
6. Complete PostgreSQL integration, backup/restore and independent failure testing before production use.
7. Obtain independent cryptographic and operational security review.
