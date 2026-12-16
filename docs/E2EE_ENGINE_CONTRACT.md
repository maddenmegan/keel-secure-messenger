# KEEL E2EE engine contract — implementation boundary

Status: design contract only; no MLS engine is integrated.

## Purpose

This contract separates the Android product/backend from the selected cryptographic engine. The engine must be a maintained, reviewed implementation of a published protocol; KEEL must not invent its own ratchet, group key schedule, transcript hash, key schedule, or authenticated membership protocol.

OpenMLS is the first proof-of-concept candidate for MLS (RFC 9420), but exact crate/tag/checksum/MSRV and Android ABI must be reconciled before dependency pinning. This document does not approve a specific OpenMLS release or cipher suite.

## Required engine operations

The eventual Kotlin/Rust boundary must provide explicit typed operations equivalent to:

- create or load an independent device credential and local MLS state;
- generate and rotate KeyPackages;
- create a conversation/group and produce an authenticated Welcome for invited members;
- process a Welcome on a new member device;
- encrypt application content for a conversation;
- decrypt and authenticate received application content;
- process proposals and authenticated Commit messages;
- add or remove a member through protocol-native membership transitions;
- export/import only protocol-defined, encrypted state when the provider explicitly supports it (never clone another device's private identity or live ratchet state);
- report conversation epoch, membership and pending-commit status without exposing keys.

The precise method names and result types will follow the pinned engine API; do not force a custom abstraction that hides protocol state transitions.

## Persistence and network ordering

MLS operations mutate cryptographic state. State persistence is part of protocol correctness, not a cache.

For a local outbound Commit or application message:

1. Load the last durably committed conversation state.
2. Ask the engine to produce the next protocol output and candidate state.
3. Persist the encrypted candidate state and outbound message/commit in one local database transaction.
4. Commit the transaction.
5. Only then send the protocol output to the relay.
6. If persistence fails, do not transmit the output; discard the in-memory candidate and reload the last committed state.

For inbound protocol messages, authenticate/process, persist the resulting state and processed-message cursor atomically before acknowledging delivery. Duplicate/replayed messages must be idempotently rejected or ignored according to the engine protocol.

If an async storage API is considered, the implementation must ensure cancellation cannot interrupt a read/modify/write transition. Until this is proven for the exact engine release, prefer its synchronous storage interface on a dedicated, bounded worker.

## Storage and trust boundary

- MLS private credentials, KeyPackages' private state, ratchets/key schedule and local group state are encrypted at rest under a device-local storage key.
- The Account Root Signing Seed is recovery-only and must never be used as an MLS device credential.
- The Archive Root Key is for the Personal Archive only; it is not an MLS group secret.
- The backend sees only protocol ciphertext, public KeyPackages/credentials and routing metadata needed for delivery.
- Push notifications contain generic wake-up metadata only, never message bodies or keys.
- No logs, metrics or crash reports may contain plaintext message content, credentials, private keys or recovery secrets.

## Membership and device lifecycle

A new phone is a new MLS client. It must join each eligible conversation with a fresh device credential and a protocol-native Welcome/Commit flow; it must not inherit the old phone's ratchet state. Removing a device requires authenticated MLS membership-removal commits and durable epoch transitions for every relevant group. Server-side device revocation alone is not a proof that the device is removed cryptographically from every group.

Historical conversations are restored separately from the encrypted Personal Archive. Archive restore must not be confused with importing live MLS state.

## Required test gates

- RFC and engine test vectors for the selected ciphersuite.
- Two-device and multi-device interoperability using independent process instances.
- Wrong credential, invalid signature, malformed ciphertext, replay, stale epoch and unknown-member rejection.
- Process death/power loss before and after local state commit and before/after network send.
- Transaction rollback and storage corruption behavior.
- Add/remove member, device revocation and forward-secrecy/post-compromise-security behavior.
- Android arm64 NDK build and tests on physical Android devices; software/hardware Keystore variations.
- Independent review of KEEL's storage provider, FFI boundary, serialization and app integration.

## Non-goals

This contract does not implement encryption, authentication, account recovery, group management, calls, or secure storage. It is not an E2EE claim. Those features become real only after an exact maintained engine is integrated and the gates above pass.
