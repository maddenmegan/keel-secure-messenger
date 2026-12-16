# E2EE engine evaluation — decision record (updated 2026-12-09)

Status: research complete; OpenMLS and Bouncy Castle Java MLS are parallel Android proof-of-concept candidates. No engine, version or ciphersuite is production-approved. No E2EE client integration has been completed.

## Why this decision matters

End-to-end encryption is the app's core security boundary. We will not create a home-grown messaging protocol, casually combine multiple ratchets, or describe opaque transport as encryption. A library must be evaluated with its persistence model, Android native integration, group semantics, device linking, recovery, upgrades, license and audit history.

## Candidate A — OpenMLS

- Implements IETF RFC 9420 Messaging Layer Security (MLS), a standard for asynchronous group key agreement with forward secrecy and post-compromise security.
- It is designed for groups from two participants upward, allowing the same group protocol model for 1:1 and multi-member conversations.
- Supports a pluggable cryptographic provider, storage provider and RNG. KEEL can keep private MLS state in an encrypted local store and expose a narrow adapter to the Android UI.
- Current public crates.io/docs.rs indexing and a crates.io package tracker show `openmls` 0.9.2 as the latest published crate version, while the upstream GitHub changelog lists `0.10.0 (2026-11-23)` and the latest source docs/workspace point at `0.10.0-rc.1`. This creates a release-artifact discrepancy that must be reconciled by checking the exact crates.io package, git tag, source commit, checksum and supporting-crate versions before a dependency is pinned. Do not assume the GitHub changelog version is the same thing as a published stable crate.
- OpenMLS is MIT-licensed. Preserve upstream notices and review the complete transitive dependency license/SBOM before distribution.
- The upstream README distinguishes targets built by CI from those tested upstream. Android targets are listed as built but not upstream-tested; KEEL must build and run its own ABI/device matrix.
- The 2026 SRLabs audit reported eight findings: one High, three Medium, two Low and two Informational. The maintainers' May 27, 2026 report stated seven fixes had been merged/released, while one Low storage-provider/state-desynchronization issue was acknowledged/being addressed at that time. Review the full report, status of each exact finding, and the exact code in the version pinned before adopting it.
- The audit scope excluded the application proof-of-concept, crypto provider, storage provider and delivery service. Therefore it does not certify KEEL's integration or backend.
- OpenMLS requires KEEL to correctly handle authentication/credential binding, group membership changes, transcript/state persistence, key-package rotation, backup/recovery, rollback and downgrade behavior.

Initial recommendation (superseded by the two-POC plan below): OpenMLS was the first Android proof-of-concept candidate. Bouncy Castle Java MLS is now a second serious candidate; neither is production-approved.

## OpenMLS application-level risk to handle

The audit acknowledged a low-severity storage provider / in-memory group state desynchronization condition: operations can mutate in-memory group state even if persistence fails. KEEL must make each MLS state transition atomic with its encrypted local storage. If persistence fails, discard the in-memory mutation, reload the last committed state and fail closed. Never continue encrypting/decrypting against a state that was not durably committed.


## Candidate D — Bouncy Castle Java MLS (new comparison candidate)

The Bouncy Castle Java project now provides an MLS implementation in its `org.bouncycastle.mls` API. The official API documentation covers MLS protocol state and key schedule, KeyPackage/Welcome/Commit/ApplicationData codecs, cipher-suite abstractions, HPKE, HKDF, AEAD and signature primitives. The official project states MLS support has been present since the 1.78.1 line; Java release 1.87 (2026-11-11) adds eleven post-quantum suites based on an IETF draft.

Potential advantages for KEEL:

- Pure Java API may simplify an Android proof-of-concept compared with introducing Rust + JNI + NDK.
- The library includes its own lightweight crypto abstractions and an MLS client/protocol state model.
- We can build a narrow Java/Kotlin adapter and test encrypted transactional state persistence without JNI first.

Important adoption constraints:

- The MLS artifact is from the standard Bouncy Castle Java release family (`bcmls-jdk18on`), while the current recovery signer and HKDF dependency use the Bouncy Castle LTS family (`bcprov-lts8on:2.73.14`). These artifacts share `org.bouncycastle` package names. Do not add both release families into one Android app and hope Gradle resolves the duplicate classes. If the BC MLS candidate is adopted, evaluate moving the complete BC dependency family together to a compatible 1.87 set, or keep MLS in an isolated native/process boundary. A split-package/duplicate-class build is unacceptable.
- Bouncy Castle Java 1.87 is not the same version line as the LTS 2.73.14 family. Compare long-term support, maintenance and future upgrade policy before changing the current LTS choice.
- The 1.87 post-quantum MLS suites are based on a draft and use private-use code points until standardized code points are allocated. Do not enable these suites for public interoperability or advertise post-quantum protection. The first POC should use the RFC 9420 mandatory classical suite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, if the implementation's exact release supports it.
- Review the full dependency/license tree and relevant security advisories. A Bouncy Castle MLS bug tracked as CVE-2026-17507 affected versions before 1.86; the selected release must be checked for the fix and tested against the precise affected code path. A recent release number does not replace a security review.
- No Android minSdk 26 / D8 / R8 / arm64 / device execution claim is made until the exact artifact is built and run in CI and on devices.

## Updated engine selection plan

Do not select OpenMLS by default solely because it was previously named the first candidate. Run two tightly scoped proof-of-concepts against the same acceptance matrix:

1. **OpenMLS Rust/JNI:** exact stable crates.io artifact, source commit and checksum reconciled; build Android arm64 (and another ABI if feasible); test synchronous transactional storage first; pin toolchain and full SBOM.
2. **Bouncy Castle Java MLS:** exact `bcmls-jdk18on` + matching BC provider family pinned as one compatible set; build minSdk 26 and current Android API; inspect R8 rules, storage atomicity and dependency/license/security notices. Compare whether adopting this path requires replacing the current Bouncy Castle LTS line for all BC primitives.

Both POCs must use the same RFC 9420 ciphersuite and test vectors. Compare Android integration complexity, audited code scope, state rollback/corruption handling, multi-device membership removal, performance, memory, license and upgrade path. Keep `libsignal` and `mls-rs` as reference candidates only unless the POC evidence changes. Until one path passes all gates and receives an independent integration review, no E2EE production claim is permitted.

## Candidate B — Signal libsignal

- Implements Signal Protocol, including Double Ratchet and PQXDH-related protocols.
- Strong technical reference and alternative, but Signal's own README says use outside Signal is unsupported and APIs/bridge layers may change without notice.
- The repository is AGPL-3.0. A legal license review is required before any adoption or distribution decision. No license change is made in this repository.

## Candidate C — mls-rs

- Implements RFC 9420 and advertises conformance tests, pluggable storage and permissive licensing.
- Its security notice says a full third-party security audit had not yet been completed. Keep as a comparison candidate, not the first implementation target.

## Version and storage API implications

The upstream changelog lists OpenMLS 0.10.0 dated 2026-11-23, including optional async storage APIs. The changelog explicitly warns that OpenMLS async storage futures are not cancel-safe; the synchronous API remains the default. The latest main-branch workspace currently references `0.10.0-rc.1` and declares Rust 1.94.0, so it must not be mistaken for a stable crates.io release. If evaluating the 0.10 API, use a pinned released artifact only and ensure no cancellation can interrupt MLS read/modify/write operations. OpenMLS 0.9.0 release notes raised MSRV to Rust 1.91; the exact MSRV and supporting crates must be read from the selected version's manifest, not inferred from main.

## Candidate POC ciphersuite

Both POCs should first evaluate the standard classical MLS ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` with an upstream-supported crypto provider. This is not a production selection. Do not enable experimental post-quantum suites or claim quantum-proof messaging. A second P-256 suite can be tested if Android/provider compatibility requires it.

## Proof-of-concept gates before choosing an engine

1. Build and run on physical Android arm64 hardware; test another ABI where feasible.
2. Create two independent devices and establish an authenticated 1:1 conversation; backend receives protocol ciphertext only.
3. Verify altered, replayed, reordered or wrong-recipient ciphertext is rejected/handled as specified.
4. Verify forward secrecy and post-compromise recovery using upstream vectors and controlled key-compromise simulations.
5. Persist state using an encrypted transactional local store; survive process death/reboot and test corruption/rollback.
6. Add and revoke a linked device without exporting its private key; generate authenticated MLS membership-removal Commits in every affected conversation.
7. Exercise membership changes and group state in a multi-device group.
8. Pass upstream test vectors and cross-implementation interoperability tests where available.
9. Generate an SBOM, pin transitive dependencies, record license notices and review the complete upstream audit report/open findings.
10. Obtain an independent review of KEEL's integration before any public E2EE claim.

## Architecture boundary

The future `E2EEEngine` adapter will expose only operations such as:

- create account/device cryptographic identity and signed delegations;
- publish/fetch signed public key packages;
- create/join a conversation;
- encrypt an application message to protocol ciphertext;
- authenticate/decrypt a received protocol message;
- process membership/device add/remove commits;
- persist/restore encrypted protocol state with atomic failure semantics.

The Android UI, Go API, push provider, logs, analytics and support tooling must never receive plaintext protocol secrets. The server stores/routs ciphertext and public protocol records only. No message preview is sent to push providers by default.

Historical restoration is separate from MLS: the new device joins as a new MLS client and locally decrypts a prior encrypted archive snapshot using the Archive Root Key. It must not clone old device ratchets/private MLS state.

## Explicitly not approved

- No production library version, algorithm/ciphersuite or post-quantum mode is approved.
- No algorithm is “100% secure” or “quantum-proof”.
- No production E2EE, secure archive restore or device revocation claim is permitted before all relevant integration and audit gates pass.
