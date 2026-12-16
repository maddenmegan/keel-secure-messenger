# Development Milestone 04 — Data Continuity & Archive Contract

Date: 2026-12-09

## Added

- Account-bound recovery and Personal Cloud Archive architecture.
- Recovery key and device-key envelope model; the server stores encrypted envelopes only.
- Message history archive separated from the short-lived delivery mailbox.
- New-device recovery flow that creates new device keys instead of copying old private keys.
- Encrypted chunk upload contract: bounded chunk sizes, contiguous indices, canonical SHA-256 digests and exact byte totals.
- Overflow-safe quota checks for committed + reserved bytes.
- Backend validation before an object can be marked committed (provider-observed size and SHA-256 must match).
- PostgreSQL migration draft for recovery envelopes, per-device key envelopes, quota, encrypted archive objects, object replicas, snapshots, upload sessions, usage ledger and minimal recovery audit.
- Cloud storage economics research and app-store naming/discovery policy draft.

## Test results

- `go test ./...`: passed.
- `go test -race ./...`: passed.
- `go vet ./...`: passed.

The new `backend/internal/archive` package is a validation contract only; it is not yet wired to HTTP routes, PostgreSQL, or object storage.

## Not implemented

- PostgreSQL driver/repository or application of migration 002.
- S3-compatible provider integration and real upload/download URLs.
- Client-side archive encryption, cryptographic format, key wrapping, archive worker or restore UI.
- Two independent production replicas and actual integrity/restore drills.
- Phone recovery / passkeys.
- Final brand name or legal trademark clearance.

## Critical status

This milestone is architecture and contract hardening, not an operational personal cloud. Do not store real user archives or claim chat-history recovery is already available.

## Naming research findings

A quick collision screen also deprioritized Nivora (multiple existing app/project uses), Mavora (an active chat app), Zevio (voice-chat/social apps), and Vaylo (social/adjacent products). No final name is selected. Store metadata must use genuine category terms, not competitor brand names.
