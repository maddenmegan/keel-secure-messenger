# KEEL — Milestone 08: Cryptographic foundation (historical baseline and current status)

Date: 2026-12-09

Status: **08A key hierarchy, 08B root-authorized backend recovery, 08C Android root-signing + HKDF provider hardening, and 08E BIP-39 Recovery Kit source adapter implemented; exact pinned Android CI, live PostgreSQL, Recovery Kit Compose UI/API wiring and E2EE integration remain pending. Not production-ready.** This is a set of sub-milestones of Milestone 08, not completion of Milestone 08.

## Why this is a sub-milestone

Milestone 08 includes the complete cryptographic foundation: E2EE, account-root key management, recovery and client-side encryption. The original 08A baseline established separation between recovery-only account authority and per-device archive-key storage. Subsequent 08B/08C work adds backend root-key registration/recovery signature verification and a Bouncy Castle Ed25519 signing adapter. Encrypted messaging, recovery Compose UI/API orchestration and complete end-to-end account recovery are still not implemented.

## Implemented source

- `crypto/AccountRecoveryKeyBundle.java`: versioned 73-byte recovery-only bundle containing a 32-byte Account Root Signing Seed and an independent 32-byte Archive Root Key. It is not intended to be stored on every device.
- `crypto/RecoveryEnvelopeCrypto.java`: 256-bit recovery entropy, HKDF-SHA-256, AES-256-GCM, random salt/nonce and authenticated account/key-version binding. The server-side representation contains ciphertext and public metadata only.
- `crypto/DeviceArchiveKeyEnvelopeCrypto.java`: wraps only the 32-byte Archive Root Key for one device using a device-local Android Keystore AES key; AAD binds account, device and key version. The Account Root Signing Seed is intentionally excluded.
- `DeviceArchiveKeyStore.kt`: stores only the Archive Root Key in app-private `noBackupFilesDir`, wrapped by a per-account non-exportable Android Keystore AES-256-GCM key. It uses atomic file replacement and exposes hardware/software/unknown protection status.
- Fail-closed overwrite guard: if an encrypted local key file exists but its original Keystore key is missing, save fails rather than creating a replacement key and overwriting the old ciphertext. A previous envelope must authenticate and the replacement version must increase.
- `tools/crypto-selftest`: standalone regression suite using Bouncy Castle for HKDF and Ed25519 and JCA for AES-GCM.
- `.github/workflows/crypto-envelope.yml`: CI job resolves the pinned Bouncy Castle LTS artifact and runs the standalone tests.

## Key separation decision

The Account Root Signing Seed is recovery-only authority. During initial setup, the client will generate the seed, publish its public key, place the seed (with the independent Archive Root Key) inside the encrypted Emergency Recovery Envelope, and then clear the plaintext seed from ordinary device storage. The seed must not be copied to every trusted device.

Each device instead has:

- its own non-exportable device-authentication key;
- its own local Android Keystore wrapping key;
- a device-local encrypted copy of the Archive Root Key;
- its own MLS credential and conversation state once an MLS engine is integrated.

Routine device linking is approved by an existing trusted device using its device-scoped authority and a separately reviewed recipient-bound envelope to transfer the Archive Root Key. Emergency recovery decrypts the recovery envelope locally, temporarily restores the root signing seed, and uses it to authorize a replacement device. The root seed is then cleared on a best-effort basis. The old device's private key and MLS ratchets are never copied.

This limits account-root signing authority on ordinary devices. It does not mean compromise of a device holding the Archive Root Key is harmless: such a device can access the archive key it has been authorized to use. Device revocation and archive-key rotation/re-encryption remain necessary controls.

## Local test results in this execution environment

- At the 08A–08C checkpoint, `./tools/crypto-selftest/run.sh` passed 51 checks (32 envelope/device-envelope; 8 payload/wire; 11 Ed25519). The later 08G checkpoint expands this to 60 checks (20 signer/upload-contract checks); see the 08G section below. Local execution uses system Bouncy Castle 1.80, not the pinned 2.73.14 app artifact.
- `go test -count=1 ./...`: passed.
- `go test -race -count=1 ./...`: passed.
- `go vet ./...`: passed.
- `go build ./cmd/api`: passed.
- Kotlin syntax/type pass for `DeviceArchiveKeyStore.kt` using minimal Android API stubs: passed. This is not an Android SDK build.

The standalone tests validate the recovery envelope, RFC 8032 Ed25519 adapter and canonical wire payloads. They do not validate Android Keystore, Android Gradle execution, MLS interoperability or an actual network recovery flow.

## Not verified here

- Android Gradle build and APK: Android SDK/Gradle are not installed in this environment.
- Android Keystore hardware-backed key creation and `KeyInfo` reporting on physical phones.
- OpenMLS Rust/NDK build: Rust/Cargo and Android NDK are not available in this environment.
- Live PostgreSQL integration from Milestone 07: requires a PostgreSQL 18 service and the PostgreSQL-tagged driver build; still awaiting a successful CI/live run.
- Production E2EE and cross-device restore.

## Corrected account-recovery boundary

The earlier server recovery prototype verifies an ECDSA P-256 identity key associated with an old per-install Android Keystore key. That prototype alone cannot recover the key if every old device is lost. It must not be represented as the final emergency recovery system.

The new design uses a distinct Account Root Signing Seed and Archive Root Key inside a client-encrypted Recovery Envelope. The 256-bit Emergency Recovery Secret never reaches the server. The root signing seed is not persisted on every device. A newly recovered device generates its own P-256 device-authentication key; it does not import an old device key.

Milestone 08B added versioned Account Root Public Key binding and root-signed emergency device-delegation verification to the backend. Milestone 08F adds Recovery Envelope storage and HTTP lifecycle: authenticated root-signed upload/rotation and challenge-bound encrypted restore fetch. Milestone 08G adds the Android canonical upload-signature payload and Ed25519 signer; the Java and Go implementations share a fixed payload/signature vector. The Android network client/UI, full local restore orchestration and routine trusted-device recipient-bound key transfer still need integration. Routine trusted-device approval must use a device-scoped authorization path; it must not require copying the recovery-only root seed.

## Cryptographic provider decision

OpenMLS was the first Android proof-of-concept candidate, but it is no longer the only candidate. Bouncy Castle Java MLS has been added as a second candidate; neither is production-approved. It implements IETF MLS (RFC 9420), is MIT-licensed, and supports external crypto/storage providers. Current public crates.io/docs.rs indexing shows `openmls` 0.9.2, while the GitHub changelog lists 0.10.0 dated 2026-11-23 and main-branch docs point at 0.10.0-rc.1. These artifacts must be reconciled and pinned by exact source, crate versions, checksums and MSRV before integration. The 0.10 line also has optional async storage; upstream says those futures are not cancel-safe, so state persistence must enforce non-cancellation/atomicity if that mode is considered. The upstream project lists Android targets as built but not upstream-tested; KEEL must establish its own ABI/device tests. The 2026 SRLabs audit reported eight findings (one High, three Medium, two Low, two Informational); maintainers reported seven fixes merged/released, with one Low issue acknowledged/being addressed at the time. The audit did not cover KEEL's integration or application crypto/storage providers. See `E2EE_ENGINE_EVALUATION.md` and the full audit report before choosing an exact version.

No custom messaging protocol, hand-written Ed25519, or experimental post-quantum cipher suite is introduced in this sub-milestone. Milestone 08E now adds a source-level 24-word BIP39 adapter pinned to `cash.z.ecc.android:kotlin-bip39:1.0.9`; exact artifact resolution, official-vector/unit-test execution in Android Gradle CI, source/JAR audit and device tests remain pending. The recovery UI and API wiring are not implemented. Bouncy Castle Java MLS remains a candidate only, not an integrated dependency. BC Java 1.87 draft post-quantum MLS suites use private-use code points and are not for public interop.

## Next sub-milestones inside Milestone 08

1. Resolve and test the exact pinned Bouncy Castle LTS 2.73.14 artifact in Android Gradle CI; run API 26/33/current-device Keystore and signature interoperability tests.
2. Build parallel OpenMLS Rust/JNI and Bouncy Castle Java MLS proof-of-concepts against the same RFC 9420 test matrix. The BC Java MLS family must not be bundled alongside the current BC LTS artifact because of overlapping `org.bouncycastle` package classes; any provider-family migration must be reviewed as a complete dependency set. Validate Android minSdk 26, ABI, R8, state persistence and transactional failure semantics.
3. Connect the Android Recovery Envelope creation/open/sign flow to the root-authorized backend APIs and PostgreSQL-persisted envelope lifecycle.
4. Complete the 24-word BIP39 Recovery Kit integration: resolve and audit the exact 1.0.9 source/JAR, run the added official-vector and round-trip JUnit tests in Android Gradle CI, pin dependency verification metadata, and build the three-word confirmation UI. Preserve raw 32-byte entropy with `toEntropy()`; never use `toSeed()` for this envelope format or expose the raw binary secret in UX.
5. Implement per-device MLS credentials/key packages, authenticated 1:1 messaging, then group messaging and authenticated membership-removal commits.
6. Add encrypted local conversation-state persistence and client-side attachment/object encryption.
7. Add recipient-bound Archive Root Key transfer for trusted-device linking and emergency recovery.
8. Run two physical Android devices, process-death/reboot, tamper/replay, device-revocation, recovery and independent review tests.

## Primitive implementation review note

`RecoveryEnvelopeCrypto` originally contained a compact HKDF-SHA-256 Extract/Expand implementation. It has now been replaced by Bouncy Castle LTS `HKDFBytesGenerator`; AES-GCM remains the platform JCA provider. Regression checks include RFC 5869 A.1 and a deterministic golden Recovery Envelope v1 ciphertext fixture, preserving the existing wire format. The local smoke test currently uses system Bouncy Castle 1.80; the project-pinned 2.73.14 artifact is resolved in CI and still needs a successful run. No new cipher or messaging protocol has been invented.

A Kotlin syntax/type pass of `DeviceArchiveKeyStore.kt` was run using minimal Android API stubs. This only checks Kotlin source syntax and expected Java interop shape; it is not an Android SDK, Gradle, Keystore or physical-device build/test.


## New research decisions — Milestone 08D review

- OpenMLS and Bouncy Castle Java MLS will be evaluated in parallel. BC Java MLS may avoid Rust/JNI complexity, but it uses the standard BC Java artifact family (`bcmls-jdk18on`), which overlaps package namespaces with the app's current LTS provider artifact. The app must never package both families together.
- The comparison POCs will first use the RFC 9420 mandatory classical suite, not draft PQ suites. Bouncy Castle 1.87 includes draft PQ suites with private-use code points; those are excluded from interoperability claims.
- Milestone 08E adds a source-level 24-word English BIP39 adapter using `cash.z.ecc.android:kotlin-bip39:1.0.9`, encoding the raw 32-byte Emergency Recovery Secret and restoring it with `toEntropy()` (never PBKDF2 `toSeed()`). Three randomly selected words must be verified before envelope creation. The exact Maven artifact, Android JUnit/build/device tests, Compose UI and Recovery API wiring remain pending; do not present it as a usable end-user feature. See `RECOVERY_KIT_CODEC_DESIGN.md` and `MILESTONE_08E_RECOVERY_KIT_CODEC_BN.md`.
- Proposed UX: allow deferral for basic chat, but require the Emergency Recovery Kit or a separately reviewed alternative before enabling Personal Archive/long-term history restore.


## Recovery Envelope upload signature — Milestone 08G

`RecoveryEnvelopeUploadPayload` builds the exact LF-separated UTF-8 signature payload accepted by `backend/internal/httpapi.recoveryEnvelopeSigningPayload`. It binds account ID, key version, exact compact KDF parameter JSON bytes, salt, nonce and SHA-256 digest of the 89-byte ciphertext. `AccountRootEd25519.signRecoveryEnvelopeUploadV1` signs it with the recovery-only root seed; local verification is provided for client tests. A shared fixed vector (including a deterministic Ed25519 key/signature) is checked by Go and Java/Bouncy Castle self-tests. This proves the signing wire contract only: no Android HTTP client or UI is connected yet.

Current local crypto self-test result: 60 checks (32 recovery/device envelope; 8 canonical root/bootstrap payload; 20 Ed25519 signer/upload contract). It uses the system Bouncy Castle 1.80 jar; the project-pinned 2.73.14 Android artifact must still resolve and pass the external CI workflow. Live PostgreSQL remains unverified in this environment.
