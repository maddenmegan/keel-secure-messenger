# Security decisions and open questions

## Accepted principles

- No custom cryptography.
- No plaintext message or attachment content in backend storage.
- Phone number and username are locators, never sufficient authenticators.
- Passkeys / trusted-device approval are preferred for account control.
- Generic push wake-up only; no sensitive previews sent through push providers.
- No default cloud backup for private app data.
- No analytics or crash reports containing message content, phone numbers, key material or tokens.

## Pending approval

- E2EE engine selection: OpenMLS Rust/JNI and Bouncy Castle Java MLS are parallel Android proof-of-concept candidates; Signal libsignal remains a reference alternative subject to AGPL-3.0 license review and its upstream external-use/API-stability caveat. No engine is production-approved yet. See `E2EE_ENGINE_EVALUATION.md`.
- Exact MLS ciphersuite and cryptographic-provider selection after Android POC, upstream audit review and interoperability tests.
- Local encrypted database implementation.
- Contact discovery protocol.
- Key transparency architecture.
- On-device model policy and eligible devices.
- Nearby/offline transport support matrix.
- Source license and governance model.

## Security claim policy

Until a security review is complete, all builds must be labelled preview / experimental. A green lock icon, “E2EE” label, or “private” marketing claim must never be displayed for an unimplemented feature.

## PostgreSQL persistence status (2026-12-09)

A PostgreSQL `database/sql` repository and embedded checksum-verified migration runner are wired into `cmd/api` when built with `-tags postgres`, using `github.com/lib/pq v1.12.3`. Startup validates PostgreSQL TLS mode, pings the database, applies migrations, and exposes a readiness check that pings the repository. Real PostgreSQL integration tests and a PostgreSQL 18.7 GitHub Actions service are configured. In this execution environment, the live tagged suite could not be run because Docker/PostgreSQL are unavailable and the Go module download is blocked. Do not describe the live integration as passed until CI or a developer workstation completes it. The API still refuses production mode. See `MILESTONE_07_POSTGRESQL_RUNTIME.md`.

## Recovery UX policy (2026-12-09)

Recovery secrets must never be required for routine login. Routine account authentication (prefer passkeys; phone number is an identifier/verification channel, and username is a discoverability handle) is separate from decrypting the account's E2EE root key and archive. A trusted device should be the smooth default for approving a new device and transferring only the Archive Root Key in a recipient-bound envelope; the recovery-only Account Root Signing Seed must not be copied to ordinary devices. If all trusted devices are lost, an offline emergency recovery phrase or recovery kit is the zero-knowledge fallback. SMS/OTP alone must never silently unlock the account root key or encrypted archive. Users must be told that losing every trusted device and the emergency recovery material makes old encrypted data unrecoverable. See `RECOVERY_UX_POLICY.md`.

## Cryptographic key hierarchy foundation (2026-12-09)

Milestone 08A adds a separate 73-byte recovery-only Account Key Bundle with two independent secrets: a 32-byte account-root signing seed and a 32-byte Archive Root Key. The root signing seed is not persisted on every device. Milestone 08C adds a Bouncy Castle LTS Ed25519 adapter for the recovery-only seed; the adapter is locally tested, but the exact pinned 2.73.14 Android/Gradle build and physical-device execution remain unverified. Each Android install separately owns a P-256 device-authentication key and an AES-256-GCM local wrapping key in Android Keystore; its local encrypted file contains only the Archive Root Key. MLS conversation credentials/state remain separate and per-device. A 32-byte random Emergency Recovery Secret wraps the complete recovery-only bundle with HKDF-SHA-256 and AES-256-GCM; the recovery secret never goes to the server. The encrypted per-device archive-key copy lives in `noBackupFilesDir`.

The standalone crypto regression suite currently passes 60 checks: 32 envelope/device-envelope checks (including RFC 5869 and a fixed v1 golden ciphertext fixture), 8 canonical payload checks, and 20 Bouncy Castle Ed25519/root-envelope-signer checks. The local run used system Bouncy Castle 1.80; it does not prove the pinned 2.73.14 artifact, Android Keystore, Android compilation, MLS interoperability, network recovery, or a production recovery service. Go and Java verify a shared deterministic Recovery Envelope upload-signature vector.

**Important correction:** the legacy server recovery prototype still uses the previous per-install P-256 account identity public key and is not the final emergency recovery protocol. The Account Root Signing Seed is a distinct recovery-only authority. Milestone 08B adds backend bootstrap binding and root-signed emergency device enrollment; 08F adds the Recovery Envelope store and HTTP lifecycle; 08G adds the Android-side canonical upload/rotation signature builder and cross-language golden vector. The Android API client/UI and complete local Recovery Envelope open/sign/orchestration, plus live PostgreSQL integration, remain pending. See `ACCOUNT_KEY_HIERARCHY.md`, `RECOVERY_ENVELOPE_FORMAT_V1.md`, `RECOVERY_ENVELOPE_API_V2.md`, `RECOVERY_ENVELOPE_ANDROID_SIGNER.md`, and `MILESTONE_08B_BN.md`.


## Milestone 08E — BIP-39 Recovery Kit source adapter (2026-12-09)

The Android source now pins `cash.z.ecc.android:kotlin-bip39:1.0.9` (MIT) for a 24-word English BIP39 representation of the raw 32-byte Emergency Recovery Secret. Restore must call `toEntropy()` and return the exact original 32 bytes; `toSeed()` is forbidden for this envelope format. A short-lived setup session keeps the secret internal and requires three randomly selected word positions to be verified before it can create the encrypted Recovery Envelope. Tests are authored for the all-zero 256-bit vector, malformed word/checksum rejection, exact round-trip, envelope recovery and wrong-word gating. The Android source/test files only passed Kotlin API-contract type checking against local stubs in this environment; the real Maven artifact has not been resolved, the Android JUnit suite/build has not run, and the feature has no Compose UI or API wiring. Do not call this production-ready or enabled for users. See `RECOVERY_KIT_CODEC_DESIGN.md` and `MILESTONE_08E_RECOVERY_KIT_CODEC_BN.md`.

## Milestone 08D — MLS engine and Recovery Kit candidates (2026-12-09)

OpenMLS is no longer the sole MLS POC candidate. Bouncy Castle Java MLS 1.87 is now a second candidate because its official Java API covers MLS client/protocol state, codecs, cipher suites, HPKE, HKDF and AEAD. The current app uses Bouncy Castle LTS 2.73.14 (`bcprov-lts8on`) for Ed25519/HKDF. The Java MLS artifact family is standard BC 1.87 (`bcmls-jdk18on`) and overlaps `org.bouncycastle` package names, so both families must not be bundled in one APK. Compare OpenMLS Rust/JNI with BC Java MLS under the same RFC 9420 mandatory classical suite and acceptance tests; if BC MLS wins, evaluate migrating the entire BC dependency family together rather than mixing LTS and non-LTS jars. No MLS engine is selected yet. Draft PQ suites using private-use code points are not enabled.

The current Recovery Kit source adapter uses a 24-word English BIP39 encoding of the raw 32-byte/256-bit Emergency Recovery Secret (256 entropy bits plus an 8-bit checksum). `cash.z.ecc.android:kotlin-bip39:1.0.9` is MIT-licensed and has been integrated at source level with `CharArray` and raw-entropy decode APIs; the exact source/artifact, JUnit execution and Android minSdk 26 compatibility still require CI/device verification. KEEL must recover the original raw 32-byte entropy with `toEntropy()` and must not call BIP39 PBKDF2 `toSeed()` for this envelope format. The feature has no completed user-facing Compose UI or end-to-end API orchestration. See `RECOVERY_KIT_CODEC_DESIGN.md`.

Proposed UX: emergency kit setup is one-time, not required for routine login, and may be deferred for basic chat with a clear warning; enabling long-term Personal Archive should require completed recovery setup or a separately reviewed alternative, so stored ciphertext is not silently made unrecoverable when all trusted devices are lost.
