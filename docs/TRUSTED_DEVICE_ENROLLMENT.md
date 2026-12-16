# KEEL — Trusted-device enrollment protocol outline

Status: architecture only; not implemented or production-reviewed.

## Goals

- Do not copy an old device's private key to a new device.
- Do not place the recovery-only Account Root Signing Seed on every trusted device.
- Keep ordinary device linking convenient; the Emergency Recovery Secret is not required while a trusted device remains available.
- Transfer only the Archive Root Key required for historical archive access.
- Give each newly linked device independent device-authentication keys and MLS credentials/state.

## Proposed flow

1. **New device creates keys.** It generates a new device-authentication key pair in its local secure key store and a fresh MLS client identity after the MLS engine is integrated. It creates a short-lived enrollment request containing a nonce, device public-key fingerprint, protocol version and expiry.
2. **Out-of-band approval.** The existing trusted device scans a QR code or compares a short authentication string over an authenticated nearby channel. The user explicitly approves the new device, its label and the requested permissions. Approval must not rely on a QR code displayed by an untrusted remote party without an authenticated channel.
3. **Server authorization.** The existing device signs a one-time enrollment challenge with its device-authentication key. The server checks that the device is active, that the challenge is unused and unexpired, and that recent account step-up authentication/risk checks passed. The server records a signed device-delegation record and returns a short-lived recipient-bound transfer authorization.
4. **Archive key transfer.** The existing device creates an encrypted envelope containing only the Archive Root Key (and key version), bound to the new device's public key, account ID, request nonce and protocol version. Use a maintained implementation of a reviewed HPKE or equivalent standard; do not hand-write the key agreement or KDF. The new device verifies the binding and stores the recovered Archive Root Key under its own Android Keystore wrapping key.
5. **Fresh messaging identity.** The new device registers its own public device key and new MLS credential/key packages. It does not import the old device's private key, MLS ratchet state or conversation epoch secrets. The server/MLS group commits add the new client as a new participant.
6. **User-visible confirmation.** Notify the account's other devices and show the new device in the security timeline. Provide an immediate revoke action.

## Emergency path

If no trusted device remains, the new device downloads the encrypted Recovery Envelope after account authentication, asks for the offline Emergency Recovery Secret, and decrypts the recovery-only Account Key Bundle locally. The Account Root Signing Seed temporarily authorizes a root-signed emergency device delegation. The device receives or derives the Archive Root Key locally, creates its own device-local wrapping key, and then clears the plaintext root seed on a best-effort basis. The server never receives the recovery secret or plaintext keys.

## Security requirements

- Single-use, short-lived challenges; replay protection; account/device binding; nonce binding; rate limits and generic failure responses.
- No SMS OTP alone may authorize an account-root recovery or decrypt keys.
- New-device approval requires a clear user gesture and a device-scoped signature.
- Recipient-bound key transfer must authenticate account ID, new device public key, challenge nonce, key version and protocol version as associated data/context.
- Revocation must remove the device from live MLS groups using authenticated membership-removal commits. API revocation alone is not enough to claim cryptographic removal from conversations.
- Archive access revocation requires a documented key-rotation/re-encryption policy. Revocation cannot erase plaintext already copied by a previously authorized device.
- All state transitions must be atomic and auditable without logging message content or secret material.
- Recovery and device-linking UX must clearly distinguish account sign-in from restoring encrypted history.

## Open decisions before implementation

- Exact HPKE suite/provider and Android support matrix.
- Device public-key format and signed delegation schema.
- How archive root key rotation and historical object rewrapping work.
- Key transparency and device timeline verification.
- Abuse/risk controls for SIM swap, account takeover and social engineering.
