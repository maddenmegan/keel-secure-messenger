# KEEL — Archive API Contract (Draft)

Status: contract draft only. No archive endpoints are exposed yet.

All private object bytes and manifests are encrypted by the client before upload. The API must never accept plaintext message history, filenames, media captions, thumbnail pixels or user-generated file names as ordinary metadata.

## Proposed endpoints

### `POST /v1/archive/uploads`

Create a short-lived upload reservation.

Request fields:
- `object_id`: random account-scoped opaque identifier.
- `format_version`: integer for the client-side encrypted object envelope.
- `ciphertext_size`: expected bytes.
- `ciphertext_sha256`: SHA-256 digest of ciphertext, hex encoded.

Response:
- `upload_id`
- short-lived one-object upload URL or provider upload capability
- allowed headers and expiration

The authorization must be scoped to one opaque object, one expected size/checksum, one account and a short lifetime. No broad bucket credentials are ever returned.

### `POST /v1/archive/uploads/{upload_id}/complete`

The server obtains object metadata from the storage provider, checks exact ciphertext size and checksum, and commits the object only after the configured primary/replica policy is satisfied. ETags alone must not be assumed to equal a whole-object SHA-256, especially for multipart uploads.

### `POST /v1/archive/snapshots`

Commit an encrypted snapshot manifest object and its opaque object references. The backend checks that all references belong to the same account, are committed, are not pending deletion, and have the required verified replicas. Snapshot sequence allocation and quota/accounting changes happen transactionally.

### `GET /v1/archive/snapshots`

List only non-content metadata: snapshot ID, sequence, timestamp, format version, encrypted byte total and state. No file names, message previews or decrypted content.

### `POST /v1/archive/restore-sessions`

Create a short-lived restore session for a newly authenticated/enrolled device. Return a list of encrypted object IDs and short-lived download capabilities. The client decrypts locally after user recovery authorization.

### `POST /v1/archive/exports`

Create a user-requested portable export. The export is encrypted with a user-controlled export key and can be downloaded to user-selected storage. Export completion must be tested before account closure.

## Required state machines

Upload: `issued -> uploading -> completed`; terminal alternatives `expired`, `aborted`, `failed`.

Object: `reserved -> uploading -> committed -> quarantined/delete_pending -> deleted`.

Replica: `pending -> verified`; failure and repair states must be observable and retried. An object must not be reported as durably committed until it satisfies the declared replica policy.

Snapshot: `building -> committed -> superseded/delete_pending -> deleted`.

## Abuse and correctness controls

- Transactional quota reservation with row locking; no concurrent-upload oversubscription.
- Per-account and per-IP rate limits at the edge; per-account object and request quotas.
- Upload size, chunk count, object count, manifest size and restore concurrency limits.
- Verify provider object size/checksum after upload; do not trust client-only completion claims.
- One-time/short-lived upload capabilities; no reusable bucket credentials.
- Idempotency keys for start, complete and snapshot commit.
- Orphaned upload cleanup and replica repair jobs.
- Audit only event type, outcome code and device ID; never log secrets, filenames or plaintext.
- Use opaque random object IDs; no global cross-user deduplication.
