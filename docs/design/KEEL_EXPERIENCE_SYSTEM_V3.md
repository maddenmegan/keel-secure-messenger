# KEEL Experience System v3

**Direction:** Quiet editorial utility — more product, less presentation.

## Typography

The application uses the **Intercom** font family supplied by the client. The user confirms the font was purchased and that permission was granted for use in KEEL. Five upright OTF weights are included: Light 300, Regular 400, Medium 500, Semibold 600 and Bold 700. The original OTF files are preserved in the app bundle.

Intercom has no Bengali glyph coverage. Latin UI content uses Intercom; Bengali characters use Android's system Bengali fallback until a dedicated Bengali family is selected. The OTF archive is bundled locally and extracted into app-private storage on first launch. Font loading requires no network access. If installation fails, the app falls back to Android's default font family instead of blocking launch.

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
