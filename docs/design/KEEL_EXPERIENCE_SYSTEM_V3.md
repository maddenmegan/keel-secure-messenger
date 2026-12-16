# KEEL Experience System v3

**Direction:** Quiet editorial utility — more product, less presentation.

## Typography

The requested Intercom font ZIP was inspected before use. Its included license file says Demo / Trial, the font contains no Bengali glyphs, and an application embedding license is required. It is therefore not bundled in KEEL.

The app uses **Hind Siliguri** by Indian Type Foundry, sourced from the official Google Fonts repository. The family supports both Bengali and Latin scripts and is released under the SIL Open Font License 1.1. Four weights are included: Regular 400, Medium 500, SemiBold 600 and Bold 700. The OFL text is packaged in the app assets and retained in source.

The family is installed locally from bundled assets on app startup; the UI remains fully offline. If font installation fails, the app falls back to Android's default font family rather than failing to launch.

## Visual changes

- Replaced the warm parchment / dark-forest presentation palette with a cleaner neutral canvas, white content surfaces and a restrained forest accent.
- Applied one dedicated font family across Bengali and Latin UI text, including Material typography and previously serif-styled headings.
- Removed the decorative connected-contact rail from the inbox. Conversation history is now the primary content.
- Removed the large dark promotional panel and the enclosing chat-list card; the inbox relies on hierarchy, whitespace and dividers.
- Simplified the KEEL wordmark and made the preview notice quiet and explicit.
- Changed the welcome hero, account identity summary and featured Spaces treatment from high-contrast dark slabs to light, readable surfaces.
- Increased conversation row height and text hierarchy for names, message previews and timestamps.
- Retained light/dark mode, adaptive layouts, navigation, sample-data disclosures, local Vault behaviour and accessibility semantics.

## Safety and functional boundaries

This remains an offline UI preview. No real account registration, OTP, message transport, E2EE or cloud archive is enabled. The app does not request INTERNET permission.

The v3 debug package id is `org.keel.messenger.debug.ui.v3`, so it installs alongside v2 without replacing its local data. The v3 app begins with its own empty local Vault; it does not import v2 app data.

## Quality gates

- Android unit tests, Debug and Release builds in GitHub Actions.
- Physical-device checks remain required for keyboard/composer, system navigation, large text, TalkBack, dark theme, font rendering, foldable resize and tablet split view.
