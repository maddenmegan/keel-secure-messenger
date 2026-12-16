# Android account-root Ed25519 adapter

**Status:** Bouncy Castle LTS-backed adapter and wire-payload validation added; Android Gradle execution and physical-device tests are pending. This is not a production approval.

## Library choice

The Android app pins `org.bouncycastle:bcprov-lts8on:2.73.14` in the Gradle version catalog. The Recovery Envelope HKDF now uses the same dependency’s public `HKDFBytesGenerator`; AES-GCM remains the JCA implementation. A fixed golden v1 ciphertext fixture protects wire compatibility across the provider change. Bouncy Castle published LTS 2.73.14 on 8 December 2026; the LTS line is based on 1.73 with compatibility-preserving updates and receives general updates through 2027 and security-only patches through 2028. The `lts8on` artifact targets Java 8 and later. The adapter uses Bouncy Castle's public lightweight Ed25519 key-parameter and signer classes, rather than Tink's `subtle` implementation classes (which Tink explicitly says are not intended for application use because they can change without compatibility guarantees).

The choice still requires a real Android build and API 26, 33 and current-device smoke tests. The BC API is portable Java code and avoids requiring Android's platform Ed25519 provider on API 26-32. This is a narrow recovery-signature adapter, not the chat E2EE engine.

## Why the root seed is not an Android Keystore key

The Account Root Signing Seed is emergency-recovery authority and must be exportable only as ciphertext inside the user-held Emergency Recovery Envelope. A non-exportable Android Keystore private key could not be restored on a replacement phone. Therefore:

- the root seed is generated from `SecureRandom`;
- it is placed in the client-encrypted recovery envelope;
- it is removed from ordinary device storage;
- during bootstrap or emergency recovery, a short-lived copy is passed to the Bouncy Castle adapter in process memory;
- the adapter clears its working seed and payload arrays on a best-effort basis and resets the signer buffer;
- no root seed is sent to the backend or kept in the regular per-device keystore.

Java/ART garbage collection and cryptographic-library internal key objects cannot be guaranteed to be zeroized. The design minimizes lifetime and copies; a production review must examine the pinned Bouncy Castle implementation and Android memory behavior.

Device authentication remains a separate P-256 key generated and held by Android Keystore. It is not replaced by this root signer. Android Keystore's Curve25519/Ed25519 support is only available on newer Android versions (Android 13+ per Android platform issue tracker), so the account root adapter must not assume the minimum supported Android API can provide an Ed25519 Keystore key. In any case, a hardware-bound non-exportable root key would conflict with emergency recovery.

## Wire compatibility

`RootRecoveryPayload.buildBootstrapV2` must match the Go backend payload:

```text
KEEL-DEVICE-BOOTSTRAP-V2\n
<canonical-lowercase-username>\n
<device-id>\n
<base64url-no-padding P-256 device signing public-key DER>\n
<base64url-no-padding raw Ed25519 root public key>
```

There is no trailing LF.

`RootRecoveryPayload.buildEnrollmentV2` must match the Go backend payload:

```text
KEEL-ROOT-RECOVERY-ENROLL-V2\n
<account-id>\n
<challenge-id>\n
<new-device-id>\n
<base64url-no-padding P-256 device signing public-key DER>\n
<base64url-no-padding 32-byte challenge>
```

There is no trailing LF. IDs use the same `[A-Za-z0-9_-]{8,80}` opaque-ID rule as the API. Usernames use the backend's canonical lowercase rule `[a-z0-9][a-z0-9._-]{2,31}`. P-256 SubjectPublicKeyInfo is parsed and its EC parameters are checked against `secp256r1` before it is signed.

The root signature is an unprefixed 64-byte RFC 8032 Ed25519 signature, byte-compatible with Go's `crypto/ed25519.Verify`. The Bouncy Castle version is pinned to the LTS line so future updates can be reviewed against the protocol vector and Android tests. The Bouncy Castle primitive is kept behind `AccountRootEd25519` so the rest of the app does not depend on library-specific APIs.

## Tests added

- Android/JUnit test uses a fixed RFC 8032 seed/public-key/signature vector through Bouncy Castle LTS.
- Android/JUnit tests verify that signatures bind account ID, challenge ID, device ID, device key and challenge bytes.
- Android/JUnit tests verify bootstrap V2 wire format and malformed input rejection.
- `tools/crypto-selftest/run.sh` now uses Bouncy Castle for HKDF and Ed25519 tests, plus JDK checks for canonical wire payloads. This local environment used the system Bouncy Castle 1.80 JAR; the project-pinned LTS 2.73.14 must still be resolved and tested by CI.
- The HKDF-SHA-256 implementation was moved from a local HMAC loop to Bouncy Castle LTS `HKDFBytesGenerator`; the RFC 5869 vector, fixed v1 golden ciphertext fixture, envelope round-trip and tamper tests guard compatibility.

## Not yet integrated

- No end-user recovery UI or API client is wired to these methods yet.
- No Recovery Envelope create/read/rotate endpoint is connected to PostgreSQL.
- The account root-key rotation and recovery-kit export ceremony is not implemented.
- No OpenMLS native library is integrated.
- No Android Gradle build, emulator test, physical device or hardware/software Keystore test was possible in the current execution environment. A standalone compatibility self-test can run against an explicitly supplied Bouncy Castle JAR; the installed local package used here is 1.80, not the pinned 2.73.14 LTS artifact.

## Security boundaries

This adapter signs only emergency device-recovery and initial root-key binding payloads. It must not be used for chat content, MLS credentials, routine device auth, archive AEAD or group membership. The Bouncy Castle LTS Java artifact is not by itself a FIPS compliance claim; any future regulated deployment must select and validate an appropriate cryptographic module and operating configuration.
