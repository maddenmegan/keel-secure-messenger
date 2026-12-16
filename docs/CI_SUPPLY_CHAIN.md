# CI supply-chain baseline

Updated 2026-12-10. Direct third-party GitHub Actions are pinned to full commit SHAs rather than mutable version tags. The release names remain in comments for human readability.

| Action | Release | Commit SHA |
|---|---|---|
| actions/checkout | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| actions/setup-go | v7.1.0 | `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` |
| actions/setup-java | v6.2.0 | `77dd5b2ce225ea11469928ac317850245a74ae78` |
| android-actions/setup-android | v4.0.4 | `be39fa834029ff78f1a44aa3bb0819b8fc2bd8fd` |
| gradle/actions/setup-gradle | v6.4.1 | `8da46b539cd8fe6ab27ca75128919a18d757604c` |
| actions/upload-artifact | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |

The Gradle setup action uses `cache-provider: basic`, not the v6 enhanced commercial provider, to keep CI caching on the open-source GitHub Actions cache path. This avoids accepting the separate terms for the enhanced provider. See the action's own setup documentation for the provider distinction.

`tools/check-actions-pinned.sh` is a local guard that rejects direct `uses:` references that are not pinned to a full 40-character commit SHA. It is also included in `tools/verify-local.sh`.

This is a static pin audit only. The GitHub Actions Pin Check app has not run against KEEL because no KEEL repository is currently accessible through the connected GitHub account. Once a dedicated repository is available, run the app against each workflow and compare its result with this table.
