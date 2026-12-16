# Reference material

The following primary sources informed the initial architecture. Re-check versions and terms before each release.

- IETF RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF): https://www.rfc-editor.org/rfc/rfc5869
- Android Keystore system and key storage: https://developer.android.com/privacy-and-security/keystore
- Android hardware-backed key attestation: https://developer.android.com/privacy-and-security/security-key-attestation
- Android `KeyGenParameterSpec`: https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec
- OpenMLS SRLabs full security-assurance report (PDF): https://srlabs.de/wp-content/uploads/2026/03/OpenMLS-Security-Audit-Report.pdf
- Signal Double Ratchet specification: https://signal.org/docs/specifications/doubleratchet/
- Signal PQXDH specification: https://signal.org/docs/specifications/pqxdh/
- Signal `libsignal` developer documentation and Android package notes: https://github.com/signalapp/libsignal
- Signal `libsignal` release history: https://github.com/signalapp/libsignal/releases
- IETF RFC 9420 — Messaging Layer Security: https://www.rfc-editor.org/rfc/rfc9420
- OpenMLS current GitHub changelog (0.10.0 dated 2026-11-23; async storage notes): https://github.com/openmls/openmls/blob/main/CHANGELOG.md
- OpenMLS public GitHub repository / platform support matrix: https://github.com/openmls/openmls
- OpenMLS docs.rs package version listing: https://docs.rs/openmls
- OpenMLS crates.io package listing: https://crates.io/crates/openmls
- OpenMLS documentation: https://book.openmls.tech/
- OpenMLS supported targets and crate documentation: https://docs.rs/openmls/latest/openmls/
- OpenMLS SRLabs audit summary (May 27, 2026): https://blog.phnx.im/openmls-independent-security-audit/
- OpenMLS source and MIT license: https://github.com/openmls/openmls
- OWASP Mobile Application Security Verification Standard: https://mas.owasp.org/MASVS/
- Android app architecture recommendations: https://developer.android.com/topic/architecture/recommendations
- Android Compose BOM setup: https://developer.android.com/develop/ui/compose/bom
- Android Gradle Plugin release notes and compatibility: https://developer.android.com/build/releases/about-agp
- AGP 9 built-in Kotlin migration guide: https://developer.android.com/build/migrate-to-built-in-kotlin
- Kotlin 2.5.0 release notes (Dec 2, 2026): https://kotlinlang.org/docs/whatsnew25.html
- Android Gradle Plugin compatibility and Kotlin plugin examples: https://developer.android.com/build/releases/about-agp
- Android AICore / Gemini Nano: https://developer.android.com/ai/gemini-nano
- ML Kit GenAI APIs: https://developers.google.com/ml-kit/genai/
- Android Wi-Fi Aware: https://developer.android.com/develop/connectivity/wifi/wifi-aware
- Android Wi-Fi Direct: https://developer.android.com/develop/connectivity/wifi/wifip2p
- Google Nearby Connections: https://developers.google.com/nearby/connections/overview
- FCM E2EE guidance: https://firebase.google.com/docs/cloud-messaging/encryption
- Signal phone number privacy and usernames: https://support.signal.org/hc/en-us/articles/6712070553754-Phone-Number-Privacy-and-Usernames
- SimpleX privacy model: https://simplex.chat/privacy/
- Briar offline messaging: https://www.briarproject.org/

## Important interpretations

- `libsignal` is a candidate only; its repository explicitly says use outside Signal is unsupported, APIs may change without notice, and the repository uses AGPL-3.0.
- OpenMLS is a candidate only; its 2026 audit summary reported eight findings (one High); seven were fixed by the report date and one Low issue was still being addressed. Its Android targets are built but not upstream-tested, so Keel must test its own native integration.
- PQXDH has specific post-quantum properties; do not generalise this into a “quantum-proof app” claim.
- MLS is a standard, not a guarantee that a particular implementation or integration is safe.
- AICore / Gemini Nano availability depends on device and OS support; on-device AI must gracefully degrade.
- Wi-Fi Aware and Wi-Fi Direct are not supported by every handset. Nearby relay must be optional.
- FCM transport encryption is not the same as application-level E2EE.

## Data continuity, archive, storage and app-store naming (checked 2026-12-09)

- WhatsApp Google Account backup limits and behavior: https://faq.whatsapp.com/407643231403807/
- Telegram cloud chat vs device-specific Secret Chat explanation: https://telegram.org/faq
- Signal Secure Backups and recovery key: https://support.signal.org/hc/en-us/articles/9708267671322-Signal-Secure-Backups
- Signal backups and device-transfer matrix: https://support.signal.org/hc/en-us/articles/10074659364122-Backups-and-Device-Transfers-on-Signal
- SimpleX encrypted chat database migration: https://simplex.chat/docs/guide/managing-data.html
- Google Account storage plans (15 GB free): https://support.google.com/googleone/answer/9004013?co=GENIE.Platform%3DAndroid&hl=en-BD
- Backblaze B2 pricing: https://www.backblaze.com/cloud-storage/pricing
- Cloudflare R2 pricing: https://developers.cloudflare.com/r2/pricing/
- Cloudflare announced R2 2027 pricing change (2026-12-08): https://developers.cloudflare.com/changelog/post/2026-12-08-r2-pricing-update/
- Wasabi Pay-as-you-go FAQ / minimum charge and minimum storage duration: https://wasabi.com/pricing/faq
- AWS S3 storage classes and designed durability: https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-class-intro.html
- Google Play metadata policy: https://support.google.com/googleplay/android-developer/answer/9898842/
- Apple App Store Review Guidelines (2.3.7 metadata): https://developer.apple.com/app-store/review/guidelines/
- App Store product page metadata/keywords: https://developer.apple.com/app-store/product-page/
- Search collision examples: https://play.google.com/store/apps/details?id=com.mavora.app ; https://play.google.com/store/apps/details?id=com.chat.zevio ; https://play.google.com/store/apps/details?id=me.vaylo.app ; https://nivoramusic.app/

## PostgreSQL runtime integration (checked 2026-12-09)

- PostgreSQL supported-version policy: https://www.postgresql.org/support/versioning/
- PostgreSQL 18.7 release and security fixes (2026-11-12): https://www.postgresql.org/about/news/postgresql-187-1712-1616-1520-1425-and-19-rc-2-released-3442/
- Official `lib/pq` changelog and Go 1.23 minimum: https://github.com/lib/pq/blob/main/CHANGELOG.md
- Official `lib/pq` driver README and connection timeout recommendation: https://github.com/lib/pq/blob/main/README.md
- OWASP Passkey Security Cheat Sheet (recovery and authenticator lifecycle): https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html

## Milestone 08 crypto provider and Recovery Kit candidate review (checked 2026-12-09)

- Bouncy Castle Java API overview / MLS support: https://www.bouncycastle.org/documentation/documentation-java/
- Bouncy Castle Java 1.87 release (2026-11-11): https://www.bouncycastle.org/download/bouncy-castle-java/
- Bouncy Castle Java LTS 2.73.14 release (2026-12-08): https://www.bouncycastle.org/download/bouncy-castle-java-lts/
- Bouncy Castle Java MLS Javadocs 1.87: https://downloads.bouncycastle.org/java/docs/bcmls-jdk18on-1.87-javadoc/
- IETF RFC 9420 — MLS mandatory cipher suite and protocol: https://www.rfc-editor.org/rfc/rfc9420
- Bouncy Castle MLS CVE-2026-17507 advisory: https://nvd.nist.gov/vuln/detail/CVE-2026-17507
- BIP39 canonical specification: https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
- Candidate Kotlin BIP39 Android library: https://github.com/ZcashFoundation/kotlin-bip39
- Candidate Kotlin BIP39 1.0.9 artifact: https://central.sonatype.com/artifact/cash.z.ecc.android/kotlin-bip39/1.0.9
- Bouncy Castle documentation notes regarding third-party licensing and Java APIs: https://www.bouncycastle.org/documentation/documentation-java/

Interpretation: Bouncy Castle Java MLS 1.87 is a candidate only. Its standard Java artifact family must not be mixed in the Android app with the current Bouncy Castle LTS 2.73.14 family due to overlapping package namespace. Draft/private-use post-quantum MLS suites are excluded from interoperability claims. The Kotlin BIP39 library is a candidate only; KEEL must use raw entropy decode for the 32-byte Recovery Secret and must not use BIP39 PBKDF2 `toSeed()` in the current envelope design.
