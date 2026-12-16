# KEEL — Recovery UX policy

## The distinction users must understand

KEEL has two separate layers:

1. **Account authentication** proves that a person may sign in to an account. A username is a public/discoverable handle, not a secret. A verified phone number is an account locator and an optional possession-verification channel, not sufficient proof for high-risk actions. Passkeys and an already-trusted device are preferred authenticators.
2. **Cryptographic data recovery** restores access to the account root key that decrypts end-to-end encrypted conversations and the Personal Archive. The backend must not possess this key in plaintext. Therefore, successful SMS/phone login alone cannot recreate it.

## User experience requirements

- Never ask for a Recovery Key during routine login or ordinary device linking.
- Routine sign-in should use a passkey where possible; phone verification may help establish/confirm the account identifier. Username may be used to find an account but never as an authenticator by itself.
- When a trusted device is still available, that device should approve the new device using its device-scoped authority and encrypt/wrap only the Archive Root Key to the new device's public key. The recovery-only Account Root Signing Seed is not copied to ordinary devices. The user should not need to type a recovery phrase.
- When all trusted devices are lost, show an emergency recovery route. A user-held recovery phrase/kit unlocks the recovery envelope locally; the secret is never sent to KEEL servers.
- Make the emergency recovery material a one-time setup/reconfirm flow, not a recurring password. The proposed UX label is **Emergency Recovery Kit**, not “Recovery Key” or “password”. Offer a secure printable/exportable kit, explain how to store it offline or in a trusted password manager, and never store the plaintext secret or phrase in KEEL analytics/logs. Do not ask for it during ordinary sign-in or when a trusted device is available.
- If the user skips emergency recovery setup, explain the consequence plainly: if all trusted devices are lost, the old E2EE history and archive may be unrecoverable even if they can sign in again with the phone number.
- Provide multiple recovery options only after threat-model review. Do not silently use SMS OTP as a replacement for the cryptographic recovery secret.
- Add account notifications, rate limits, risk checks, challenge expiry, single-use enforcement, device revocation, and session rotation to recovery.

## Recommended recovery hierarchy

1. **Trusted-device approval (best routine path):** existing phone/tablet/laptop approves a new device with a device-scoped signature; only the Archive Root Key is re-wrapped to the new device's generated public key.
2. **Synced passkey as sign-in convenience:** a platform passkey may let the user authenticate on a new device if their password manager/platform has synced it. This does not automatically imply that the KEEL root key is recoverable; do not conflate the two.
3. **Emergency recovery phrase / kit:** used only when no trusted device remains. It decrypts a recovery envelope locally and enables the client to prove possession of the recovered account identity key.
4. **Future optional social recovery:** threshold/guardian recovery could be explored later, but only with explicit threat modelling, recovery abuse controls, and user education.

## Security boundary

The Recovery Key is a high-entropy cryptographic recovery secret, not a 4–6 digit PIN and not an SMS code. A 24-word English BIP39 representation of the raw 32-byte high-entropy Emergency Recovery Secret is the current candidate, not yet approved. BIP39 maps 256-bit entropy plus an 8-bit checksum into 24 words. The app must decode the words directly to the original entropy; it must not apply BIP39 PBKDF2 `toSeed()` to the recovery secret. Before adoption, review the exact word-list library/source, license, test vectors, dependency status, Android minSdk support, input normalization and memory handling. A Bengali UI may explain the process, while the recovery words remain from a vetted English word list until a separately vetted, interoperable word list is available.

## Plain-language product copy (draft)

> Signing in proves this account is yours. Your Recovery Kit is what lets a new device unlock your encrypted history if every trusted device is lost. You won't need it for everyday sign-in. Keep it somewhere safe and separate from your phone.

> If you lose every trusted device and your Recovery Kit, KEEL cannot decrypt your old messages or archived files for you. This is the trade-off that keeps KEEL from holding the keys to your private data.

## Cryptographic implementation direction (Milestone 08A)

The account-root signing seed and Archive Root Key are distinct, independent secrets in a versioned, recovery-only Account Key Bundle. The full bundle is wrapped only for emergency recovery by a client-generated 256-bit Emergency Recovery Secret. It is not copied to every device. Each device separately stores only the Archive Root Key, wrapped by its own non-exportable Android Keystore AES key. The emergency secret is used only to decrypt the recovery envelope locally. It is not used for routine login, sent to the backend, or entered as an SMS/OTP substitute.

The legacy V1 prototype still verifies the old per-install P-256 identity key and is restricted to accounts without an account-root public key. Root-enrolled accounts use the V2 account-root public-key/emergency-delegation flow. The backend now has a root-signed Recovery Envelope upload/rotation and challenge-bound restore-fetch lifecycle; Android source can sign the exact upload payload, but the Android API client/UI and complete local recovery orchestration remain pending. Routine trusted-device linking must use device-scoped approval and transfer only the Archive Root Key. See `ACCOUNT_KEY_HIERARCHY.md`, `RECOVERY_ENVELOPE_API_V2.md` and `MILESTONE_08_CRYPTO_FOUNDATION.md`.


## Proposed one-time setup experience (pending implementation)

- Normal chat/account creation should not start with a mandatory 24-word typing task. After account creation, show a calm, short explanation and offer the one-time Emergency Recovery Kit setup. The user can defer it for basic chat, but the app must clearly mark that all-devices-lost recovery is not configured.
- Before enabling Personal Archive / long-term cross-device history restore, require the user either to complete the Emergency Recovery Kit setup or to complete a reviewed alternative recovery method. Otherwise the cloud copy could remain encrypted but permanently unreadable after loss of all trusted devices; the UI must not imply guaranteed restore.
- During setup, generate 32 bytes from a CSPRNG. Encode these raw bytes as a 24-word BIP39 candidate phrase; verify it with checksum and ask the user to confirm a few randomly selected positions. Never display the phrase in notifications, logs, analytics, crash reports or clipboard by default. Disable screenshots/recording on the recovery screen where platform support permits, while warning that no screen control can prevent a second camera or a compromised OS.
- Use `char[]` / mutable byte buffers where supported; avoid long-lived Java/Kotlin `String` copies. Clear input buffers on completion and do not claim guaranteed heap zeroization.
- For emergency recovery, authenticate account control separately, fetch only the encrypted recovery envelope, ask for the phrase locally, decode it to the original 32-byte secret, decrypt and locally validate the key bundle, then sign the root-authorized device-enrollment challenge. The phrase itself never goes to the server.
- Regeneration/rotation requires an already trusted device or successful current recovery. Rotate the recovery envelope version, verify the new envelope by decrypting it locally before replacing the old one, and provide an overlap/recovery window that avoids stranding users.

The source adapter currently uses `cash.z.ecc.android:kotlin-bip39:1.0.9` (MIT) and has source-level codec tests. Artifact resolution, Android Gradle/JUnit execution and a complete user-facing setup/restore UI remain pending. See `RECOVERY_KIT_CODEC_DESIGN.md` and `MILESTONE_08E_RECOVERY_KIT_CODEC_BN.md`.
