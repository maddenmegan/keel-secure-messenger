# KEEL account key hierarchy — v1 design record

Status: design + primitive implementation in progress. Not production-approved.

## Design goals

- A phone number, username, SMS OTP, passkey or server session must not be the only thing that can decrypt historical messages or the Personal Archive.
- Each physical device owns its own non-exportable device-authentication and local-wrapping keys.
- The account-root signing private key must **not** be copied to every trusted device. A single compromised phone should not automatically expose the account's root signing authority.
- Account recovery must not require copying an old device's private key.
- Signing authority, archive-encryption keys, device-local protection keys and MLS conversation state are separate domains.
- A newly linked device is a new cryptographic participant. It does not inherit another device's private MLS state or ratchets.

## Key roles

| Key | Created / held by | Purpose | Sent to server? | Recovery model |
|---|---|---|---|---|
| Account Root Signing Seed | Generated at account creation; encrypted into the client-side Emergency Recovery Envelope, then cleared from ordinary device storage; not persisted on every device | Signs emergency-recovery device delegation and root-level account transitions. Uses a 32-byte Ed25519 seed. The Android `AccountRootEd25519` adapter now derives its public key and creates RFC 8032 signatures using the Bouncy Castle Java LTS lightweight API (`bcprov-lts8on:2.73.14`), subject to exact-artifact CI and Android verification. | Never in plaintext; server receives public key and signatures only | Only in client-encrypted Emergency Recovery Envelope; decrypted temporarily during initial/recovery operations |
| Account Root Public Key | Published during account creation | Verifies root-signed account/device recovery authority and signed root transitions | Yes; public data | Re-published only through a verified root-rotation process |
| Archive Root Key | Created independently at account creation | Root secret for Personal Archive. Per-object/per-snapshot keys must be derived with domain-separated HKDF; do not reuse it directly for each file. | Never in plaintext | Included in emergency recovery envelope and transferred to a newly trusted device as a recipient-bound encrypted envelope |
| Device Authentication Key | Generated separately on each Android device in Android Keystore; current prototype P-256 | Authenticates that device to KEEL APIs and signs device-bound challenges | Public key only | Not copied; new device generates a new one |
| Device Local Wrapping Key | Generated separately per account/device in Android Keystore; AES-256-GCM | Encrypts only that device's local Archive Root Key copy at rest | Never | New device creates a new wrapping key after trusted-device transfer or emergency recovery |
| MLS Device Credential / Key Schedule | Generated and maintained by vetted MLS engine on each device | Conversation key packages, epochs, message encryption/decryption and membership changes | Public credential/key-package material and protocol ciphertext only | Not cloned; new device joins as a new MLS client |
| Emergency Recovery Secret | Generated client-side with 256 bits of CSPRNG entropy | Opens the account recovery envelope when no trusted device remains | Never | User keeps an offline recovery kit; not requested for routine login |
| Recovery Envelope | Created client-side | AES-GCM-wrapped recovery-only Account Key Bundle (Account Root Signing Seed + Archive Root Key) | Ciphertext + KDF metadata only | Downloaded by authenticated recovery flow and unwrapped locally |
| Device Archive-Key Envelope | Created separately for each device | AES-GCM-wrapped Archive Root Key bound to account, device and key version | Only as recipient-bound ciphertext during a trusted-device transfer; local copy remains local | Recreated for every device; no root signing seed included |

## Recovery-only Account Key Bundle format v1

The current Java primitive serializes a fixed 73-byte payload:

- 8-byte magic: `KEELROOT`
- 1-byte format version: `1`
- 32-byte account-root signing seed (opaque Ed25519 seed; the current Android adapter uses Bouncy Castle Java LTS)
- 32-byte independent Archive Root Key

**Important:** this complete bundle is for the emergency recovery envelope and must not be persisted on every trusted device. The account-root signing seed should be decrypted only for the narrow operation that needs it, then cleared on a best-effort basis. Per-device local storage contains the Archive Root Key only.

The bundle remains a data container, not a general signing API. The recovery-only seed may be passed only to the narrow `AccountRootEd25519` adapter for an explicitly authorized recovery/root-transition operation. The adapter does not authorize routine chat signing, device authentication or MLS credentials. Do not log or serialize the bundle outside the authenticated envelope formats.

## Per-device local Archive Root Key envelope

Each device stores only the Archive Root Key, wrapped with AES-256-GCM under a device-local AES key generated in Android Keystore. The wrapping key is non-exportable. The encrypted file is stored in the device's app-private `noBackupFilesDir`.

AAD binds the envelope to:

- account ID
- device ID
- archive-key version
- envelope format version

If the local Keystore wrapping key is missing while an encrypted file still exists, the app must fail closed and start the appropriate trusted-device transfer or account recovery. It must never silently generate a replacement key and overwrite the only ciphertext copy. Before a versioned replacement, the old envelope must authenticate successfully and the new key version must be strictly higher.

Hardware-backed protection is reported only after querying Android Keystore `KeyInfo`; devices that cannot provide hardware backing are not falsely described as StrongBox/TEE-backed.

## Emergency recovery envelope v1

- Recovery Secret: 32 random bytes from `SecureRandom`; no password or SMS code.
- KDF: HKDF-SHA-256 with a random 32-byte salt and fixed domain-separation `info` string.
- AEAD: AES-256-GCM, fresh 12-byte nonce, 128-bit authentication tag.
- AAD binds account ID and monotonically increasing key version.
- Binary recovery envelope currently has a 144-byte encoding for the 73-byte recovery bundle plus GCM tag and header.
- The server stores suite identifiers, salt, nonce, key version and ciphertext only. The Recovery Secret never leaves the client.

This is a high-entropy secret; HKDF is used for derivation, not as a password-hardening function. Do not change it into a user-chosen short PIN. Milestone 08E adds a source-level 24-word English BIP39 codec adapter pinned to `cash.z.ecc.android:kotlin-bip39:1.0.9`. It encodes the raw 256-bit Emergency Recovery Secret and restores it with `toEntropy()`; the BIP39 PBKDF2 `toSeed()` operation is not part of KEEL recovery. The adapter enforces three randomly selected word confirmations before it creates the encrypted envelope. Exact Maven artifact resolution, Android Gradle/JUnit execution, dependency verification, UI, and device tests remain pending; it is not yet a usable end-user feature.

## Trusted device linking vs emergency recovery

- **Routine device linking:** an already trusted device approves the new device. The new device generates its own P-256 device-authentication key and its own MLS credentials. The trusted device authorizes the new device and sends the Archive Root Key in a recipient-bound encrypted envelope. It does not export the Account Root Signing Seed or any old device private key.
- **Emergency recovery:** when all trusted devices are lost, the user opens the recovery envelope locally with the Emergency Recovery Secret. The account-root signing seed is used for a root-signed recovery authorization and then cleared. The new device gets its own device key and a new Archive Root Key envelope.
- SMS/OTP or passkey authentication can prove account control, but does not by itself reveal either root secret.

## History restoration vs live E2EE

These are separate systems:

- MLS protects future live conversations and membership changes.
- The Archive Root Key decrypts previously committed encrypted history snapshots and attachments. A device authorized to hold this key can access the archive; local device compromise therefore remains a real risk and requires device revocation plus archive-key rotation/re-encryption controls.
- A new device creates new MLS credentials and joins each conversation. It obtains permitted history by locally decrypting the encrypted archive; it must not copy the old device's MLS ratchets or private state.

This separation allows cross-device history restoration without cloning old device live-session state.

## Rotation and revocation

- Every bundle and envelope is versioned.
- Account-root rotation creates a new version and requires a signed transition from the prior root or an approved recovery/guardian process.
- Archive object keys are derived per object and version. Rotation must support rewrapping or re-encrypting archive data without changing the root key in place.
- Revoking a device at the HTTP API is not enough: every MLS conversation containing that device must process an authenticated membership-removal Commit and persist the resulting new epoch. Until that completes, the UI must not claim the device is cryptographically removed from all conversation groups.
- If the MLS provider/state store fails to persist a transition, discard the in-memory mutation, reload the last committed state, and fail closed.

## Memory and implementation limitations

Java byte arrays are cleared on best effort when the bundle is closed, but the JVM, JIT, garbage collector and cryptographic provider may make internal copies. Zeroing a Java array is not a proof that every copy has been erased from memory. Keep plaintext key lifetimes short, avoid logs, keep heap dumps disabled for release builds, and use native/OS-backed secure facilities where justified.

The current implementation does not yet:

- sign an end-user device-delegation flow beyond the initial V2 bootstrap and emergency recovery adapter;
- connect the Recovery Kit codec to a safe Compose setup/restore UI and API flow;
- transfer the Archive Root Key to another device using a recipient-bound public-key envelope;
- integrate an MLS engine;
- encrypt chat messages or attachments in the Android UI;
- save/recover account key bundles through the backend API;
- sync or restore archive contents.

These are explicit Milestone 08 follow-up tasks. The Android root-signing adapter now exists behind `AccountRootEd25519` using Bouncy Castle Java LTS. The backend Recovery Envelope store/API lifecycle also exists, and Android can now sign the exact upload/rotation payload. A shared Go/Java golden vector proves canonical payload and Ed25519 signature parity. However, exact pinned-artifact CI, Android-device execution, Android API client/UI orchestration, account-root rotation, full Recovery Kit export/import and MLS integration remain pending. Do not claim E2EE or complete recovery until these gates pass.


## Backend root-authorized recovery — Milestone 08B

The Go API now has a separate V2 recovery path. Account bootstrap can bind an optional raw 32-byte Ed25519 account-root public key using the first device's P-256 identity signature over the V2 bootstrap payload. `/v2/recovery/challenges` stores a five-minute challenge bound to the proposed device ID and P-256 signing public key; `/v2/recovery/complete` accepts a 64-byte Ed25519 signature made with the locally recovered account-root seed. The signed payload binds account ID, challenge ID, new device ID, new device public key and nonce. Successful completion atomically consumes the challenge, revokes prior devices, enrolls the new device and creates a session.

The root seed and Recovery Secret never reach the API. Root-enrolled accounts cannot downgrade to the legacy V1 per-install identity-key recovery route. The Go backend now has authenticated root-signed Recovery Envelope upload/rotation and challenge-bound encrypted restore-fetch endpoints with memory, development-file and PostgreSQL repository implementations. Android has a Bouncy Castle LTS root-signing adapter plus a canonical upload-signature payload builder, verified against the same golden vector as Go. The Android client still is not wired to the network API; local envelope decryption orchestration, Recovery Kit export/import UI, PostgreSQL live verification, device-recipient Archive Key transfer and complete end-user recovery remain pending. See `ROOT_AUTHORIZED_RECOVERY_V2_API.md`, `RECOVERY_ENVELOPE_API_V2.md` and `MILESTONE_08G_ANDROID_ENVELOPE_SIGNER_BN.md`.


## Recovery Kit codec — Milestone 08E source adapter

The Android source now pins `cash.z.ecc.android:kotlin-bip39:1.0.9` (MIT) as the 24-word English BIP39 codec. The public API uses `CharArray`, validates the mnemonic checksum and converts a phrase back to raw entropy. The codec is source-integrated but has not yet been built against the resolved Maven artifact in Android Gradle CI; exact source/JAR audit, checksum pinning, official vectors, minSdk 26 device tests and Compose UI remain mandatory.

For a 32-byte CSPRNG Emergency Recovery Secret, BIP39's 256-bit entropy plus 8 checksum bits maps to 24 eleven-bit word indexes. KEEL calls `toEntropy()` to recover those original 32 bytes. It must never call BIP39's PBKDF2 `toSeed()` for this envelope format. A short-lived setup session holds the raw secret and will not create an encrypted envelope until three randomly selected word positions are verified. This is source integration, not a completed user-facing recovery feature. See `RECOVERY_KIT_CODEC_DESIGN.md` and `MILESTONE_08E_RECOVERY_KIT_CODEC_BN.md`.

## Crypto provider hardening — Milestone 08C

`RecoveryEnvelopeCrypto` now delegates HKDF-SHA-256 to Bouncy Castle LTS `HKDFBytesGenerator` rather than maintaining a local HMAC/ HKDF loop. AES-256-GCM, envelope v1 encoding, AAD and HKDF domain-separation info remain unchanged. A fixed v1 ciphertext golden fixture protects byte-level backward compatibility. The current local tests have run against system Bouncy Castle 1.80; the exact app pin `2.73.14` still needs external Gradle CI resolution and Android execution.
