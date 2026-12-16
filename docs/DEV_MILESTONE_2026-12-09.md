# Development milestone — 2026-12-09

## Implemented in this work session

- Authenticated trusted-device enrollment endpoint (`POST /v1/devices`). An existing device must sign the new device ID and P-256 signing public key with the account identity key.
- Authenticated device inventory endpoint (`GET /v1/devices`); public signing keys are not exposed by the response.
- Account-scoped device revocation; revoked sessions are rejected when next used.
- Rate limits for device enrollment, device listing, inbox listing and message acknowledgement.
- Moved operator-registration rate limiting ahead of registration-token comparison so failed token guesses are counted too; added a regression test for the fourth request in a one-minute window.
- Hardened the development server launch defaults: loopback-only bind by default, non-loopback refusal unless a clearly named isolated-development override is set, and a 32-byte minimum registration secret.
- Bounded in-memory rate-limit map to avoid unbounded growth from many source IPs. This is a development guard, not distributed production rate limiting.
- Android Keystore P-256 key manager wire format aligned with backend bootstrap/auth/message signature formats; username normalization now uses `Locale.ROOT`.
- OpenAPI contract, README, implementation status and backend milestone docs updated.
- Android Gradle configuration migrated to AGP 9 built-in Kotlin (removed the redundant Kotlin Android plugin and legacy `kotlinOptions` block). Added a GitHub Actions workflow to assemble a debug APK on Gradle 9.6.0/JDK 21 when the repository is hosted and CI runs.
- E2EE engine evaluation added. OpenMLS is the first Android POC candidate; Signal libsignal remains an alternative subject to license/API review. No engine is integrated yet.
- Added a first local-only Private Vault notes implementation: per-note AES-256-GCM encryption through a non-exportable Android Keystore key, random record IDs, authenticated metadata, no-backup app storage, bounded record sizes/count, file integrity verification and screenshot blocking while the Vault tab is visible. The storage engine now has an injectable key-provider boundary and a JUnit test suite.
- Updated the Vault UI to create, list and delete encrypted notes on-device. The app still has no network permission, so this does not depend on or connect to the messaging backend.
- Added a persistent random device ID in app-private no-backup storage and surfaced local device identity/signing-key storage status in the Account screen; it explicitly reports that server registration is not connected.

## Verification

Run from `backend/`:

```sh
gofmt -w ./cmd ./internal
go test ./...
go test -race ./...
go vet ./...
```

All four commands passed in the development environment during this milestone. The OpenAPI YAML was also parsed successfully and includes 10 paths.

## Still explicitly incomplete

- The Go service still uses an in-memory store; restart loses all state.
- PostgreSQL migration exists but is not connected to a repository implementation.
- Phone verification, passkeys and public self-registration are not implemented; bootstrap is admin-token gated.
- Android networking/authentication/chat UI flows are not connected to the backend. No APK build was possible because Gradle, Android SDK and the Gradle wrapper are absent here; the new Vault implementation is source-reviewed only, not device-tested.
- There is no client-side E2EE yet. The mailbox accepts opaque signed bytes and cannot determine whether those bytes are ciphertext.
- QR pairing UX, identity-key recovery/rotation, phone verification, passkeys, PostgreSQL persistence, E2EE, attachments, push/WebSocket, calls, group features and on-device AI remain unimplemented. Vault biometric gating, recovery and independent crypto audit also remain pending.
- No external security audit has been performed on Keel.

This milestone is engineering progress, not a releasable messenger. Never use it for real private conversations.
