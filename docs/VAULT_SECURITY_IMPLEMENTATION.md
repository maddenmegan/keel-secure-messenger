# Private Vault — first local implementation

## What this slice does

- Stores notes only; it is not yet a general-purpose file vault.
- Generates an AES-256 key in Android Keystore. The key is non-exportable through the Android Keystore API.
- Encrypts each note with `AES/GCM/NoPadding`, a fresh 96-bit IV and a 128-bit authentication tag.
- Authenticates the format magic, version and random record ID as additional authenticated data (AAD). Renaming a record or changing the header causes decryption/integrity verification to fail.
- Stores encrypted records in `noBackupFilesDir/private-vault-v1`, with random UUID filenames and no plaintext title/body metadata in the filename.
- Writes to a temporary file, flushes file contents, then atomically renames where the filesystem supports it.
- Bounds each note to 256 KiB, title to 100 characters / 512 UTF-8 bytes, and the vault to 100 notes.
- Blocks Android screenshots and recent-task thumbnails while the Vault screen is visible via `FLAG_SECURE`.
- Provides a key-destruction method for future “destroy vault” UI. Destroying the key makes remaining ciphertext unreadable.

## What it does not claim

- This is local-at-rest encryption, not end-to-end encryption for messaging.
- It does not protect decrypted text from a compromised OS, root-level attacker, malicious accessibility service, keyboard/IME, or an attacker controlling the unlocked app process.
- It does not yet require biometric or device-credential authentication to use the vault key.
- It does not provide cross-device sync, encrypted export, recovery, key rotation, or audited anti-forensics.
- It has not been compiled or run on a physical Android device in this environment. API/device compatibility and failure behavior remain to be tested.
- Screenshot blocking reduces casual capture, but cannot prevent every form of external recording or privileged capture.

## Required before public beta

1. Build and test on API 26, current Android, and at least one low-memory device.
2. Add `BiometricPrompt` / device-credential gating with an authentication-bound Keystore key and a clear lock timeout.
3. Add explicit lock-on-background and process-death behavior; clear sensitive Compose state where feasible.
4. Add encrypted export/recovery design with key rotation and user-held recovery material; do not silently back up plaintext.
5. Add instrumentation tests for create/read/tamper/delete/key-loss, concurrent writes, process restart, low storage and corrupted records.
6. Conduct independent review of nonce management, AAD binding, key lifecycle, backup exclusion and error handling.

## Current source-level checks

- The Vault storage/crypto engine uses an injectable key-provider interface.
- A JVM smoke test with a deterministic test key provider passed round-trip, ciphertext-only file storage, AES-GCM tamper rejection, and path-traversal ID rejection.
- A JUnit 4 test suite is included in `app/src/test` for round-trip, tamper, delete, size limits and identifier validation.
- These checks do not exercise Android Keystore, hardware backing, Android filesystem semantics, Compose lifecycle or real devices. The Android Gradle build has not yet run in this environment.

## Data format (v1)

`KEELVLT1` (8 bytes) | version (1 byte) | random GCM IV (12 bytes) | AES-GCM ciphertext + tag.

AAD = magic || version || UTF-8 record UUID.

Plaintext = updated-at epoch millis (8 bytes) || title length (2 bytes) || title UTF-8 || body length (4 bytes) || body UTF-8.
