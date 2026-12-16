# Phase 0 — Technical Specification

**Project:** Secure Messenger (working codename: Keel)  
**Version:** 0.1 / 8 December 2026  
**Status:** Architecture proposal for implementation; not a security certification.

## 1. Product intent

Build an independent Android-first communication platform with strong end-to-end privacy, transparent security controls, a carefully designed interface, and useful collaboration tools beyond one-to-one chat.

The product must earn trust through independently reviewable code, reproducible release practices, protocol conformance tests, external security review, and honest security claims. Absolute or “100% secure” promises are prohibited.

### Product principles

1. **Private by default:** message bodies, attachment contents, voice notes and call media are protected end-to-end.
2. **Minimise collection:** do not collect a datum merely because it may be useful later.
3. **User-owned identity:** phone number is private and optional for discovery; username is a shareable handle. Neither is an authentication secret.
4. **Device-aware security:** each device has its own cryptographic identity and can be inspected, approved, or revoked.
5. **Visible trust:** clearly show identity changes, device additions, verification state, retention and metadata exposure.
6. **Local-first intelligence:** any AI assistance on private conversations is opt-in and processed on-device where supported. No message content is silently uploaded to a cloud model.
7. **No security theatre:** no fake “military-grade” badges, fake lock states, or claims that screenshots / copied content can be universally prevented.
8. **Quality over feature count:** ship one dependable secure workflow before enabling more services.

## 2. Target users and first release scope

### Initial audience

People who need private one-to-one communication and small-group collaboration, including individuals, families, teams, creators, and small organisations. Initial usability and localisation testing should include Bangla and English users and low-to-mid-range Android devices.

### MVP release target

- create account using a username or verified phone number as a locator;
- register one device and bind a passkey / credential;
- create or accept a contact invitation using QR code or exact username;
- verify a contact's safety number / identity fingerprint;
- exchange one-to-one text messages using E2EE;
- receive generic push wake-up notifications, never plaintext message previews from the push provider;
- inspect and revoke linked devices;
- view a privacy panel that explains what the service can and cannot see.

Group chat, file sharing, calls, multi-device sync, offline nearby relay and AI assistance are staged after the above is stable.

## 3. Product differentiation — hypotheses, not exclusivity claims

The market already contains products with strong privacy features. Signal supports username-based discovery and phone-number privacy; SimpleX uses a design without global user IDs; Briar supports nearby/offline messaging; therefore we must not describe these capabilities as uniquely ours.

Our proposed combination to validate with user research:

### A. Privacy Ledger

A per-conversation, understandable panel showing:
- content protection status and current protocol version;
- verified / unverified contact identity;
- devices participating in the conversation;
- what metadata the server receives (e.g. delivery timing, queue routing token, IP at connection time);
- message and attachment retention settings;
- whether notification previews are disabled;
- relevant key or device changes.

This is an explanation and control surface, not a magic security score.

### B. Identity & Device Trust Timeline

- each device has a distinct cryptographic identity;
- new device linking requires approval from an already trusted device or recovery material;
- show key changes with date and reason where known;
- signed append-only key transparency records are a later milestone;
- QR / safety-number verification remains available for high-risk contacts.

### C. Private Spaces

A conversation can optionally contain structured tools: shared notes, tasks, polls, event planning, pinned files and decision history. These objects must receive the same E2EE treatment as messages. Do not add cloud collaboration features that silently bypass the privacy model.

### D. Nearby Continuity

An optional nearby mode can transfer queued messages or files directly over Wi-Fi Aware / Wi-Fi Direct / Bluetooth-based transport when compatible devices are close. Use authenticated E2EE envelopes over the peer link. Device/hardware support is not universal; this must be an explicit fallback mode, not the sole transport.

### E. On-device Private Assistant

Opt-in tools such as local translation, transcription, summary, rewriting and action-item extraction. Use Android AICore / Gemini Nano where present or a separately evaluated local model. Model availability and speed vary by device. The assistant must clearly show when content stays on-device; if a task would require cloud processing, ask explicitly and show exactly what will be sent. No silent server-side processing of private chats.

### F. User-controlled data lifecycle

Per-conversation retention windows, encrypted attachment expiry, local-only notes, export and deletion controls. Explain that expiry cannot erase content already copied, photographed, exported or captured by a compromised endpoint.

These are product hypotheses. They do not prove competitors cannot build similar features.

## 4. High-level architecture

### Android client

- Kotlin + Jetpack Compose.
- Unidirectional UI state flow; screen-level ViewModels, Kotlin coroutines and Flow.
- Domain/data/UI separation; dependency injection once the project grows beyond a small app.
- Local database encrypted with keys protected by Android Keystore; evaluate SQLCipher or an audited encrypted-storage implementation before use.
- Use StrongBox when supported, but fall back safely to TEE/Keystore; never make hardware availability a reason to weaken cryptographic protocol properties.
- No backup of cryptographic secrets or message database by default. Recovery must be an explicit E2EE design, not a generic Android cloud backup.
- Network security configuration must reject cleartext traffic. Add `INTERNET` permission only when a reviewed transport client is introduced.

### Backend (independent infrastructure)

Recommended initial service decomposition (can be a modular Go service before splitting):

1. **Identity service:** account ID, username mapping, optional encrypted phone number and phone lookup token.
2. **Device registry:** device public identity keys, signed prekeys, device certificates, approval/revocation state.
3. **Prekey service:** publishes and leases public prekey bundles; private keys never leave clients.
4. **Mailbox / delivery service:** stores opaque recipient routing tokens and ciphertext envelopes with bounded TTL; no decryption key.
5. **Attachment service:** stores ciphertext blobs only; encryption happens on the client.
6. **Transparency service:** later, append-only signed key-change records with external monitoring / witnesses.
7. **Push gateway:** generic wake-up signal only; no message body, sender name or attachment preview.

### Infrastructure

- Go HTTP/WebSocket edge service; PostgreSQL for account/device/mailbox metadata; S3-compatible object storage for ciphertext blobs.
- Redis only if later justified for ephemeral presence / rate limits; do not make it a source of truth.
- secrets in a managed KMS/HSM or separately protected secret store; database backups encrypted and access logged.
- separate environments and credentials for development, staging and production.
- infrastructure-as-code, signed deployments, dependency inventory (SBOM), vulnerability scanning and tested restore procedures.

The current Go development backend is a single-process vertical slice for admin-gated bootstrap, device-key challenge authentication, trusted-device registry and signed opaque mailbox delivery. It defaults to in-memory storage; `KEEL_DATA_DIR` enables a bounded, atomic JSON snapshot store for single-instance development and restart testing. That file store is not encrypted at rest and is not production persistence. It is not the production architecture described above: PostgreSQL, object storage, push, WebSocket, TLS termination, distributed abuse controls and E2EE are not yet connected. The Android app still has no network permission. A first local-only encrypted-notes Vault exists, but it is separate from chat encryption and does not sync.

## 5. Identity and authentication model

### Account identity

- Internal account ID: random, opaque identifier; not derived from phone number or username.
- Username: unique, user-chosen handle; public sharing is opt-in. Rate-limit lookup and protect against enumeration.
- Phone number: verified E.164 identifier; private by default; user controls discoverability. Store encrypted phone number separately from its keyed lookup token. Keep the lookup HMAC key outside the database (KMS/secret manager). Never log the raw number.
- Login: user can enter either username or phone number to locate the account. The locator alone never authenticates.
- Preferred authenticator: passkey using Android Credential Manager / FIDO2-compatible credential flow. Provide recovery codes and an explicit recovery path.
- SMS OTP: acceptable for initial phone verification and narrowly scoped recovery; not sufficient alone for adding a new device, exporting data or changing security settings.
- New device: require approval from an existing device or high-entropy recovery material; notify all trusted devices.

### Contact discovery

- First choice: QR invitation or exact username.
- Phone number discovery: opt-in per user and independent from phone-number login.
- Do not upload a raw address book. Evaluate private set intersection / OPRF-based contact discovery only after a formal privacy review.

## 6. Cryptography decision record (provisional)

### One-to-one messaging

Evaluate a maintained, externally reviewed Signal-protocol implementation (PQXDH-style asynchronous session setup plus Double Ratchet). `libsignal` is a candidate, not yet approved: its own documentation says it primarily serves Signal's clients/servers and does not promise API stability for external consumers. Before adoption, verify current license, supported Android bindings, update policy, security review history, FIPS/export implications if relevant, and ability to pin/reproduce builds.

Do not implement a custom ratchet, key agreement, signature scheme or AEAD protocol.

### Group messaging

Evaluate MLS (IETF RFC 9420) and a maintained implementation such as OpenMLS. MLS defines asynchronous group key establishment with Forward Secrecy and Post-Compromise Security; the implementation and client integration still need independent review. Do not assume a draft integration is secure because the RFC is standardised.

### Post-quantum claims

If the selected one-to-one implementation supports PQXDH or a successor, document its precise security properties. Do not call the entire app “quantum-proof”: post-quantum key establishment does not automatically make account authentication, signatures, metadata, backups, endpoints or every group/call path post-quantum secure.

### Attachments

- Client generates a fresh random content key per file.
- Encrypt locally with a reviewed AEAD construction and unique nonces.
- Upload ciphertext only; transmit content key and integrity metadata inside the E2EE message.
- Strip EXIF/location metadata by default for shared image copies, with a clear opt-out when users need original metadata.
- Use authenticated chunked encryption for large files; never reuse nonces under the same key.

### Calls

Later milestone: WebRTC for media transport with a separately specified end-to-end media encryption layer (e.g. an evaluated SFrame / insertable-stream design). DTLS-SRTP alone protects transport hops but does not automatically prove that a media relay cannot access call media.

## 7. Threat model

### Assets

- message plaintext and attachment content;
- account recovery credentials and passkeys;
- device identity keys and ratchet state;
- contact graph, phone number, IP address, timing and routing metadata;
- local notes, shared Space data and call media.

### Adversaries

- network attacker / malicious Wi-Fi operator;
- compromised or curious server operator;
- database or object-storage breach;
- malicious or compromised contact;
- SIM-swap / account takeover attacker;
- lost or stolen unlocked device;
- malicious keyboard, accessibility service, screen recorder or malware;
- state-level or targeted attacker with endpoint exploit capability.

### Core mitigations

| Threat | Required mitigation | Residual risk |
|---|---|---|
| Server/database breach | E2EE; ciphertext-only mailbox and blob storage; secret separation | metadata, account and routing records may remain exposed |
| MITM / key substitution | authenticated sessions, safety numbers, key transparency roadmap | first-contact verification depends on user action until transparency rollout |
| SIM swap | passkeys, device approval, recovery codes; SMS not sole factor | carrier compromise can still aid account recovery abuse |
| Lost device | device lock, Keystore-backed keys, remote device revocation, local data protection | unlocked or rooted endpoint may expose active session data |
| Push provider exposure | generic wake-up only | provider may still learn token and timing metadata |
| Notification leak | no plaintext preview by default; user-controlled preview | OS-level metadata and sender timing may remain visible |
| Malicious attachment | sandboxed parsing, MIME validation, size limits, safe previews | parser vulnerabilities cannot be eliminated entirely |
| Abuse / spam | rate limits, invite controls, block/report, privacy-preserving abuse controls | anti-abuse controls can create metadata trade-offs |
| Screenshot / copy | explain endpoint limitations; optional Android secure-window mode | cannot stop external camera, rooted device or recipient copying |

### Explicit non-goals

- Do not promise protection on a fully compromised operating system or malicious endpoint.
- Do not promise that disappearing messages erase recipient copies.
- Do not promise anonymity merely because a phone number is hidden.
- Do not claim that a server has no metadata unless the architecture and tests prove it.

## 8. Privacy and data retention policy

- Collect the minimum fields required to deliver service.
- Do not store plaintext message bodies, attachment plaintext or private cryptographic keys on backend servers.
- Keep operational logs free of phone numbers, message text, access tokens, key material and attachment names.
- Define mailbox expiry, unclaimed-message TTL and attachment TTL in policy and code.
- Delete queued ciphertext after successful delivery and retention expiry, subject to retry rules.
- Document backup retention and deletion propagation; backup deletion may be delayed by immutable backup policy.
- No ad tracking, no sale of personal data, no training on private chats.
- Optional diagnostics must be opt-in, redacted, minimal and self-hostable where practical.

## 9. Notifications, offline and network constraints

- FCM can provide delivery wake-up, not E2EE by itself. Send opaque event identifiers only; app fetches ciphertext from the independent service and decrypts locally.
- Do not send sensitive text in standard OS notification payloads.
- Provide a no-preview mode and lock-screen privacy controls.
- For users without Google Play Services, evaluate a self-hosted push strategy and foreground/periodic-sync trade-offs; Android background restrictions mean no universal instant-delivery promise.
- Nearby mode uses Wi-Fi Aware / Wi-Fi Direct / Bluetooth-based APIs when supported. Capability detection and clear fallback UX are mandatory.

## 10. UI / UX specification — “unslop” rules

### Visual direction

- Editorial, calm, highly legible; product UI should feel art-directed rather than assembled from default chat templates.
- Base palette: warm mineral paper, ink, muted neutral, a single deep cobalt accent; restrained secondary colors only for semantic status.
- Typography: humanist sans for UI, optional restrained serif display accent; no more than two families.
- Spacing: 4 dp base unit, 8 dp rhythm; dense areas remain readable.
- Shapes: mostly 10–16 dp corner radii, not every item inside a floating rounded card.
- Iconography: one consistent optical size and stroke weight; do not mix emoji, filled glyph packs and thin line icons.
- Motion: purposeful transitions, usually 120–220 ms; respect Reduce Motion and avoid decorative animation.
- No gratuitous gradients, giant glowing shields, generic AI-generated hero art, excessive pill chips, random glassmorphism or copy-pasted WhatsApp/Telegram layouts.

### Quality gates

- 48 dp minimum interactive targets (unless platform-specific exception is documented).
- WCAG-aligned contrast; scalable text and screen-reader labels.
- Loading, empty, error, offline, permission-denied and retry states designed before feature completion.
- Test small screens, large fonts, Bangla text expansion, low-end devices and dark mode.
- Animations must not hide security state or delay essential interactions.

## 11. Delivery roadmap and acceptance gates

### Phase 0 — specification (this document)

Done when product principles, threat model, candidate protocol decisions, data inventory, UX direction and implementation gates are reviewed.

### Phase 1 — application foundation (current development slice)

- Android Compose app shell with Inbox / Spaces / Vault / Account navigation.
- static Inbox / Spaces / chat-preview data only; no network permission and no real messaging.
- sign-in identifier choice UI for username or phone; identity/auth flow is not wired into the app yet.
- P-256 Android Keystore device-key source aligned to the backend wire format; Android SDK build/device behavior still unverified.
- local-only encrypted-notes Vault source using Android Keystore AES-256-GCM, no-backup storage and screenshot blocking; biometric gate/recovery/device tests pending.
- Go development backend for device identity proof, trusted-device management and signed opaque mailbox; memory store by default with an optional single-instance development file snapshot store. PostgreSQL production persistence and E2EE are not implemented.
- automated Go API tests, Vault JVM crypto/storage tests with injected test key, OpenAPI draft and security documentation.

### Phase 2 — identity and device registration

- passkey enrollment / sign-in integration;
- optional phone verification and username registration;
- device identity creation and secure key storage;
- device approval / revocation flows;
- recovery model, abuse controls and privacy-preserving identifier lookup.

### Phase 3 — one-to-one encrypted text

- select a maintained protocol implementation;
- publish and lease public prekeys;
- client-side encrypt/decrypt and ratchet state persistence;
- ciphertext-only mailbox / acknowledgements / retry / offline queue;
- two-device integration tests and protocol conformance vectors.

### Phase 4 — security and reliability hardening

- MASVS-based test plan and MASTG review;
- static analysis, dependency scanning, fuzzing, backup/restore tests;
- key-change and identity verification UX;
- external security review before any public beta.

### Phase 5 — differentiated capabilities

- Private Spaces: notes, tasks, polls, file collaboration, all E2EE;
- private contact discovery evaluation;
- Privacy Ledger and key transparency;
- on-device AI tools with capability detection and no silent cloud fallback;
- nearby/offline relay on supported hardware.

### Phase 6 — media, groups and ecosystem

- encrypted file/voice notes;
- MLS-based groups after implementation review;
- E2EE calls;
- multi-device sync;
- iOS / desktop clients and migration tooling.

## 12. Release requirements

No public release may claim “secure” or “private by default” until:

- the production protocol and crypto library versions are pinned and reviewed;
- independent security review is complete for the release scope;
- no critical/high unresolved security findings remain;
- message bodies and attachment contents are confirmed ciphertext-only on servers by test;
- backup/restore and device revocation are tested;
- threat model and data-flow diagrams match code;
- dependency licenses and SBOM are published;
- release builds are signed and reproducible as far as practical;
- incident reporting and vulnerability disclosure procedures exist.

## 13. Open decisions

1. Final brand name, package ID and public repository owner.
2. Whether one-to-one encryption uses libsignal or another reviewed, maintained implementation after API/license review.
3. Whether group E2EE uses OpenMLS and which cipher suite.
4. Backend hosting region and jurisdiction.
5. Recovery UX: recovery key vs trusted-device quorum vs optional encrypted backup.
6. Push delivery for non-GMS Android devices.
7. Exact source license split and contributor governance.
