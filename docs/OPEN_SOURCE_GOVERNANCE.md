# Open-source governance — initial proposal

- Keep Android client, backend, API contract and security design documents in a public repository once the owner and brand are confirmed.
- Require pull-request review for changes to authentication, cryptography, key storage, backup, notification payloads and logging.
- Require dependency pinning, license checks, SBOM generation and vulnerability scanning in CI.
- Publish security advisories and a responsible vulnerability disclosure contact before public beta.
- Tag releases, sign release artifacts and document the exact source commit used for each APK.
- Do not accept AI-generated code into security-critical modules without human review, tests and documented rationale.
- The current scaffold is MIT-licensed. Final client/server license split, contributor agreement policy and third-party dependency notices must be reviewed before public distribution.
