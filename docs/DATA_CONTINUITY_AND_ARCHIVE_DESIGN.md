# KEEL — Data Continuity & Personal Cloud Archive

Status: architecture proposal for review; not implemented in production.
Date: 2026-12-09

## Product promise

The product goal is **account-bound continuity**, not a claim of infallible or literally permanent storage.

A user's phone is an access device, not the only authoritative home of their history. After a supported recovery flow, a newly enrolled device must be able to restore the user's archived chat history, saved files, and archive collections even when the old phone is unavailable.

We must never promise “100% safe”, “forever”, “unlimited free”, or “impossible to lose”. Storage providers, accounts, encryption keys, companies, networks, and legal obligations can fail or change. The honest promise is: encrypted-by-client storage, tested redundancy, versioned recovery points, visible retention/quota, regular integrity checks, straightforward export, and clear account-closure rules.

## Two independent data planes

### 1. Live messaging plane

- Each message is encrypted on the sender's device using a reviewed E2EE protocol before it leaves the device.
- The relay stores opaque ciphertext for delivery to the recipient's authorized devices.
- Mailbox delivery retention and long-term history retention are separate policies. Deleting a delivered queue item must not silently delete a user's archive.
- Every user's authorized devices receive independently encrypted/synchronized data. Adding a new device must not copy an existing device's private signing key.
- Group messaging must use a reviewed group protocol (MLS evaluation remains separate) and must not be improvised as a custom group cipher.

### 2. Personal archive plane

The archive is separate from ordinary chat delivery. It is the durable, account-bound source from which a replacement device can restore history and media.

- Before upload, the client packages the selected local history and attachment references into an archive snapshot and encrypts it locally.
- Media is encrypted client-side in bounded chunks. Each file gets a fresh data-encryption key; the key and human-readable metadata are inside the encrypted manifest.
- The server sees only random object IDs, encrypted bytes, coarse object sizes, account/quota accounting, and operational timing. It must not receive filenames, captions, thumbnails, plaintext message bodies, or content-derived global deduplication hashes.
- The server does not choose or possess the archive decryption key.
- A snapshot manifest is itself encrypted. The server can validate ciphertext lengths and storage checksums, but cannot inspect its content.
- Object keys are random opaque identifiers and must not contain usernames, phone numbers, file names, or message text.

## Key hierarchy and recovery

The final algorithms and binary envelope must be selected from maintained, independently reviewed cryptographic libraries. This section defines responsibilities, not a new cryptographic protocol.

1. At account creation, the client generates an Account Root Signing Seed and a separate Archive Root Key. The public root key is registered with the account service. The root seed is placed inside a client-encrypted emergency Recovery Envelope and then cleared from ordinary device storage; it is not copied to every trusted device.
2. Each device generates its own non-exportable device-authentication key and its own local Android Keystore wrapping key. It stores only the Archive Root Key locally, encrypted under that device's wrapping key.
3. For routine device linking, an already-trusted device approves the new device using device-scoped authority. It transfers the Archive Root Key to the recipient device using a reviewed recipient-bound envelope. The old device's private key, account root signing seed and MLS ratchets are not copied. The exact HPKE/key-agreement construction must be selected from a maintained, reviewed implementation; no custom wrapping protocol is permitted.
4. A separately generated, high-entropy Emergency Recovery Secret wraps the recovery-only bundle (Account Root Signing Seed + Archive Root Key). The server stores only the encrypted recovery envelope, never the recovery secret or plaintext bundle.
5. Per-object random keys are wrapped under archive keys derived/managed from the Archive Root Key using domain-separated derivation. Wrapped object keys and filenames live inside the encrypted archive manifest.
6. A passkey or verified phone/email may help authenticate/locate an account, but must not by itself decrypt the archive. Authentication and cryptographic recovery are separate controls.

### Recovery when the old phone is lost

- The user signs in or proves control of the account using configured account-authentication factors.
- The new phone creates a new device key pair; it never imports the old phone's device private key.
- If another trusted device exists, that device approves the new device and transfers only the Archive Root Key in a recipient-bound envelope.
- If no trusted device remains, the user opens the encrypted recovery envelope locally with the Emergency Recovery Secret. The recovered Account Root Signing Seed authorizes a root-signed emergency device delegation; the new device then keeps its own device keys. The root seed is cleared on a best-effort basis after the operation.
- The client downloads encrypted archive snapshots and decrypts them locally.
- A fresh messaging-device session is established. Historical archived messages are read from the encrypted archive; old ratchet/session state is not blindly reused as the new device's live messaging state.

If both the old devices and the recovery secret are lost, a zero-knowledge design cannot magically recover plaintext. The UI must say this clearly and require recovery-key confirmation before the user starts relying on the archive.

## Archive lifecycle

### Upload

1. Client reserves quota for an object/snapshot.
2. Backend returns a short-lived, object-specific upload authorization. No bucket credentials are shipped to the client.
3. Client streams encrypted chunks directly to object storage; bounded chunks allow retry/resume without reading the entire media file into memory.
4. Completion verifies ciphertext size and checksum, then records the object as committed.
5. Client uploads/commits an encrypted manifest referencing committed opaque object IDs.
6. Backend commits the snapshot transactionally only after all referenced objects have the required verified replicas.

### Restore

- Device downloads an encrypted manifest first, verifies its checksum, then restores selected objects.
- The client decrypts locally after the user unlocks the account recovery material.
- Restore is resumable and reports exactly which items are restored, missing, or awaiting another replica.
- The user can restore messages only, media only, or the complete archive.

### Versions, deletion and retention

- Keep multiple recovery points (e.g. recent daily snapshots and a longer weekly/monthly ladder) rather than overwriting the only backup.
- Use soft-delete/quarantine with a clearly disclosed undo window, then propagate deletion to every replica and retained version according to the published policy.
- A user's permanent-delete request must not be defeated by an indefinite object lock. Legal holds, if any, must be explicit and narrowly scoped.
- Orphaned uploads expire and are garbage-collected after a grace period.
- Account closure triggers export availability, a clear grace period, then deletion from primary and replica stores; backup retention and deletion completion must be disclosed.

## Device storage policy

The cloud archive is the authoritative long-term copy; the phone is a cache and work surface.

- Default media mode: encrypted cloud-first storage with a bounded local cache and streaming/preview where supported.
- User controls: cache limit, Wi-Fi-only upload, cellular upload, auto-download policy, offline pinning, and “keep on device”.
- Clearing cache deletes only the local cached copy, never the cloud archive.
- A local original selected from Gallery is not removed by the app. Only the app's own downloaded/cache copy can be cleaned automatically.
- Never report “saved to cloud” until upload, checksum verification, and required replica confirmation have succeeded.
- Large videos use authenticated chunk/range delivery. No single huge plaintext temporary file should be required for ordinary playback.

## Durability and sustainability

- Target at least two independent storage failure domains for committed archive objects (separate provider accounts and preferably separate regions/providers). A single vendor's internal replication is not enough to protect against account suspension, operator error, credential compromise, or provider-wide failure.
- Track per-replica state and checksum. Run scheduled integrity scrubs and automatic repair from a verified copy.
- Perform regular restore drills using randomly selected archived accounts and report measurable restore success/latency internally.
- Store a separate encrypted catalog/export of object IDs and checksums; backups of the catalog must not be the only copy of the data.
- Use rate limits, upload quotas, abuse controls, provider-budget alerts, and anomaly detection to prevent storage-bill abuse.
- No “unlimited free lifetime storage” plan. Free storage must have a defined quota; paid capacity must cover expected replicated bytes, requests, bandwidth, support, tax/payment costs, fraud and margin.
- The service should provide a documented account export format so users can migrate their data even if the company discontinues the service.

## First release scope

1. Account-level recovery envelope and new-device key enrollment.
2. Explicit recovery-secret setup and recovery test during onboarding.
3. Encrypted full snapshot of chat history, with incremental snapshots later.
4. Encrypted file archive with quota accounting and resumable uploads.
5. New-device restore on Android-to-Android first; cross-platform only after portable cryptographic format and iOS client are implemented.
6. User-visible archive status, last successful backup, used/quota, replica health in service dashboard (not private provider data), and export/delete controls.

## Non-goals for first release

- Literally permanent or unlimited storage.
- Public share links or CDN delivery of private media.
- Global cross-user deduplication.
- Custom encryption protocol.
- Automatic deletion of a user's Gallery originals.
- Restoring live ratchet state by copying one device's private keys to another.
- Promise of account recovery if all trusted factors and recovery material are lost.
