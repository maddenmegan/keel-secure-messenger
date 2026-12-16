# Backend file-store milestone

Status: implemented and tested as a **single-instance development persistence bridge**. It is not production persistence.

## Scope

The Go `store.Store` interface now has a `store.File` implementation. Set `KEEL_DATA_DIR` to use it; without that variable the server retains its in-memory default. The file store persists:

- accounts and usernames;
- device public signing keys, enrollment and revocation state;
- one-time authentication challenges;
- session token hashes and expiry;
- opaque mailbox envelope bytes and acknowledgements.

An HTTP integration test closes the store, reopens it, starts a new API handler and proves that the existing bearer session still authenticates and the pending mailbox item remains available.

## Integrity and local filesystem controls

- A single schema-versioned JSON snapshot is written to a same-directory temporary file.
- Temporary snapshot mode is `0600`; the temp file is synced before atomic rename, then the containing directory is synced.
- New store directories are created with mode `0700`; existing directories with group/other permissions are rejected.
- Existing snapshot and lock paths must be regular files, not symlinks; opens use `O_NOFOLLOW`.
- A non-blocking `flock` prevents two API processes from opening the same data directory simultaneously.
- Snapshot decoding rejects unknown fields, trailing JSON, unsupported schema versions, oversized files, duplicate IDs and broken account/device references.
- A mutation whose snapshot write fails before rename is rolled back in memory. A failure after rename is reported as a potentially committed operation; the in-memory state is kept aligned with the renamed snapshot.
- The file store has a 128 MiB snapshot limit and serializes mutations within one process.

## Explicit limitations

- This is not PostgreSQL, does not support horizontal scaling, and rewrites the complete bounded snapshot for each mutation.
- Snapshot contents are **not encrypted at rest**. Mode `0600` and directory mode `0700` are access controls, not encryption.
- Mailbox payloads are accepted as opaque bytes. The server cannot prove they are ciphertext; the current protocol is not end-to-end encrypted.
- There is no multi-host locking, replication, point-in-time recovery, backup encryption or production migration management.
- The implementation uses Unix `flock` and no-follow file opens; the backend runtime target for this store is Linux/Unix development.
- A server process crash releases the kernel file lock; the lock file itself intentionally remains in place.

## Local use

```bash
mkdir -m 700 -p .keel-data
KEEL_DATA_DIR="$PWD/.keel-data" \
KEEL_REGISTRATION_TOKEN='at-least-32-random-bytes-here' \
go run ./cmd/api
```

The `.keel-data/` directory is git-ignored. Do not use real personal data or public hosting with this store.

## Verification performed

- Store-level tests: restart persistence for account, device, challenge, session and mailbox rows; permissions; same-directory lock; corruption/version rejection; symlink rejection; mutation rollback; closed-store behavior; concurrent mutations.
- HTTP integration test: authenticated `/v1/me` and pending inbox message remain available after closing and reopening the store.
- `go test ./...`, `go test -race ./...`, and `go vet ./...`.

## Next engineering milestone

Implement and integration-test the PostgreSQL repository against a real PostgreSQL instance, preserving the same `store.Store` contract and moving challenge consumption/session issuance/message insertion into appropriate transactions. Require TLS verification for remote database connections and least-privilege credentials. The current environment could not download a PostgreSQL Go driver, so no untestable driver dependency was added in this milestone.
