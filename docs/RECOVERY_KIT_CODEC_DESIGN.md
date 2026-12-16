# KEEL Emergency Recovery Kit codec

Status: **BIP-39 codec adapter integrated in Android source; dependency and Android CI verification pending. Not production-approved.**

## What is being encoded

KEEL creates a 32-byte (256-bit) uniformly random Emergency Recovery Secret using `SecureRandom`. The human-readable kit is a reversible representation of those exact 32 bytes. It is not a password, PIN, user-selected phrase or account identifier.

## Adopted implementation candidate

The Android source now wraps `cash.z.ecc.android:kotlin-bip39:1.0.9` from Zcash (`MIT`). The upstream library documents:

- an English BIP-39 wordlist;
- 24-word mnemonic creation from entropy;
- `CharArray`-oriented APIs and explicit `clear()`;
- word-list and checksum validation;
- `toEntropy()` to recover the exact original entropy;
- no runtime dependencies beyond Kotlin standard library.

The artifact is version-pinned in `gradle/libs.versions.toml`. Maven Central lists release 1.0.9 from 20 March 2025. This is a small, specialized library and the last published release is not recent; the MIT licence and upstream test claims do not by themselves establish security or maintenance quality. The exact artifact source/JAR, wordlist hash, official vectors, Android minSdk 26 behaviour, dependency verification and SBOM remain review gates.

Sources:

- https://github.com/zcash/kotlin-bip39
- https://central.sonatype.com/artifact/cash.z.ecc.android/kotlin-bip39/1.0.9
- https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki

## Exact entropy rule — critical

BIP-39 encodes 256 bits of entropy plus the first 8 bits of SHA-256(entropy), split into 24 groups of 11 bits. The checksum catches many transcription errors; it is not an authentication factor.

KEEL uses `MnemonicCode(entropy)` to encode and `MnemonicCode(words).toEntropy()` to decode. It must **never** call the library's `toSeed()` PBKDF2-HMAC-SHA512 method for this envelope format. `toSeed()` produces a different 64-byte seed and would not recover the 32-byte value used by `RecoveryEnvelopeCrypto`.

## Code now present

- `app/src/main/java/org/keel/messenger/crypto/RecoveryKitCodec.kt`
  - Creates a short-lived setup session from a CSPRNG-generated 32-byte secret.
  - Performs an encode → `toEntropy()` self-check before exposing the words; only after the exact 32-byte round-trip check is the caller-owned entropy copy cleared.
  - Exposes word copies as mutable `CharArray` objects for presentation; callers must clear the copies.
  - Creates the existing encrypted Recovery Envelope without returning the raw secret to UI code.
  - Restores exactly 32 bytes from precisely 24 lowercase English words, validating the BIP-39 word list and checksum.
  - Clears the supplied input word arrays, joined phrase buffer and mnemonic object on completion/failure.
- `app/src/test/java/org/keel/messenger/crypto/RecoveryKitCodecTest.kt`
  - official-style all-zero 256-bit vector (23 x `abandon`, final `art`);
  - exact entropy round trip;
  - invalid checksum, invalid word count, invalid word, uppercase input and word-order mutation rejection;
  - recovery-word → envelope → recovered bundle round trip;
  - setup-session close/fail-closed behaviour.

## Security and UX rules

- Label it **Emergency Recovery Kit**, not password.
- The 24 words are shown only during setup/recovery. They are not sent to the server, analytics, crash reports, logs, notifications or clipboard by default.
- Avoid retaining words as immutable `String` values. Android text rendering may require short-lived strings; those cannot be reliably zeroized by the JVM. Keep them out of logs and clear mutable buffers immediately after rendering/verification.
- Ask the user to verify the three selected random word positions before uploading/enabling the Recovery Envelope. The session API now enforces this gate; the Compose UI that collects and checks the answers is not yet wired.
- Users may defer setup for basic chat, but must complete the Kit or a separately reviewed alternative before enabling long-term Personal Archive/history restore.
- The phrase must be stored offline and privately. A photograph or stolen phrase grants recovery authority.
- A 24-word phrase protects the 256-bit secret. It does not prevent malware or an unlocked compromised phone from reading already-decrypted data.
- If all trusted devices and the Emergency Recovery Kit are lost, old ciphertext cannot be decrypted.

## Required gates before production

1. Resolve and build the exact Maven artifact in Android Gradle CI; inspect the source JAR and confirm the exact upstream commit/version.
2. Verify the official BIP-39 English list and test vectors against the resolved artifact; pin a reproducible dependency checksum and produce an SBOM.
3. Run `:app:testDebugUnitTest`, debug/release builds and R8/minSdk 26 checks with the pinned dependency.
4. Run Android instrumentation tests on API 26, API 33 and a current Android release; verify UI lifecycle, screenshot/clipboard restrictions and memory handling.
5. End-to-end test Recovery Kit → local envelope unwrap → Ed25519 root signature → V2 recovery API on a clean second device.
6. Add UI confirmation at randomly selected word positions; envelope upload must not occur before successful verification.
7. Independent cryptographic and application-security review.

## Limitations to communicate

- The 8-bit checksum detects some transcription mistakes but does not authenticate the owner or protect a copied phrase.
- `CharArray` and explicit clearing reduce accidental retention but Java/Kotlin runtimes do not guarantee zeroization of every intermediate copy.
- A codec adapter in source is not a complete account recovery feature. The recovery UI, API client wiring, envelope persistence, Android build, physical-device flow and full history/archive restore remain incomplete.
