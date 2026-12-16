# Third-party notices

## Bouncy Castle Java LTS

KEEL's Android application uses `org.bouncycastle:bcprov-lts8on:2.73.14` for the
recovery-only Ed25519 seed import, public-key derivation, signing and local
signature verification adapter.

Bouncy Castle is distributed under the Bouncy Castle Licence. The authoritative
licence text and release information are available from:

- https://www.bouncycastle.org/licence/
- https://www.bouncycastle.org/download/bouncy-castle-java-lts/

The dependency is pinned in `gradle/libs.versions.toml`. Update it only after
reviewing the release notes, validating the Android build, running the RFC 8032
vectors and reviewing any API or security changes.

## Kotlin BIP-39

KEEL's Emergency Recovery Kit codec uses
`cash.z.ecc.android:kotlin-bip39:1.0.9` to encode/decode the exact 32-byte
recovery entropy as a 24-word English BIP-39 mnemonic and to validate the
word-list checksum. The library is published under the MIT License.

- Source: https://github.com/zcash/kotlin-bip39
- Artifact: https://central.sonatype.com/artifact/cash.z.ecc.android/kotlin-bip39/1.0.9
- BIP-0039 specification: https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki

KEEL uses `toEntropy()` for recovery. It must not use the library's
`toSeed()` PBKDF2 derivation for this envelope format. Review the pinned source
and release before upgrades; no dependency update is automatic.
