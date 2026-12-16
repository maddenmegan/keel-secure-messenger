# Phase 1 — Historical implementation baseline

> This document records the original Phase 1 snapshot. Later Milestones 05–08 supersede backend/recovery status below; use the root README and milestone reports for the current state.

## Android foundation

- Kotlin + Jetpack Compose application shell.
- Four destinations: Inbox, Spaces, Vault and You / Account.
- Static conversation and collaboration examples for design review.
- Click-through conversation preview.
- Username vs phone-number sign-in identifier selector.
- Android Keystore P-256 identity/device-signing key manager, Base64url wire helpers, authentication challenge signatures and message-envelope signatures, plus a persistent random device ID stored in app-private no-backup storage. The Account screen reports local key storage status and correctly says server registration is not connected. Source is present but its Android build and on-device behavior have not been verified in this environment.
- Local encrypted-notes Vault source: AES-256-GCM, non-exportable Android Keystore key, per-record random IV and ID, authenticated format/version/record ID, app-private no-backup storage, atomic file write where supported, record size/count limits, and screenshot blocking while Vault notes are displayed. This is not cloud-synced and is not a chat E2EE implementation.
- Explicit preview labels so mock data cannot be mistaken for delivered or encrypted messages.
- Manifest has no INTERNET permission; backups are disabled for this early UI build.

## Backend development vertical slice

- Admin-gated account bootstrap with identity-key-signed initial device binding.
- One-time device challenge authentication using P-256 ECDSA signatures, matching Android Keystore public-key encoding.
- Hashed opaque bearer-token representation and short-lived sessions.
- `/v1/me`, signed opaque message submission, device-scoped inbox, acknowledgement, trusted-device linking, device listing and device revocation.
- Strict JSON parser, bounded request/ciphertext sizes, basic per-IP rate limits and HTTP security headers.
- PostgreSQL target migration and OpenAPI contract draft.

## Verified in this environment

- `cd backend && go test ./...` — passed.
- `cd backend && go test -race ./...` — passed.
- `cd backend && go vet ./...` — passed.
- The API integration tests cover bootstrap gating, single-use challenges, signed mailbox delivery, mailbox isolation, acknowledgement, forged-signature rejection, trusted-device linking and revoked-session rejection.

## Not yet implemented / verified

- At the time of this Phase 1 snapshot, PostgreSQL and root-authorized recovery were not yet wired. Later work adds a PostgreSQL `database/sql` repository/runtime behind the `postgres` build tag and the root-authorized Recovery Envelope API lifecycle. Live PostgreSQL execution and the full Android recovery client remain unverified; see the current README and Milestones 07–08 reports.
- The Android Vault source has not been built against the full Android SDK or exercised on a physical device. Its platform-independent crypto/storage engine passed a JVM smoke test with an injected test key provider; Android Keystore behavior, biometric/device-credential key gating, encrypted export/recovery, vault lock timeout, editing, and independent crypto review remain pending.
- QR/out-of-band device-pairing UX, phone-number verification/login and passkeys.
- Client-side E2EE protocol integration and actual E2EE. OpenMLS/Signal libsignal comparison is documented in `E2EE_ENGINE_EVALUATION.md`; no engine is approved or integrated yet.
- Android networking, identity key generation/storage, encrypted local database, real inbox and message send/receive UI.
- File attachment encryption/storage, group protocol, push/WebSocket, calls, synced spaces, on-device AI and nearby relay. The first local encrypted-notes Vault slice exists, but it is not a full personal file vault.
- Android Gradle build / APK was not run here: no Android SDK, Gradle installation or wrapper JAR is available in this environment.
- External security audit and physical-device testing remain future gates.

## Release policy

Do not distribute this build as a secure messenger. It is a development slice with optional single-instance development persistence (not production storage) and a local-only Android UI prototype.
