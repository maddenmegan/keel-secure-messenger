# KEEL Android UI Direction

## Product intent

KEEL should feel familiar to people who already use modern messaging apps, while having a distinct visual identity of its own. WhatsApp is a reference for interaction conventions—conversation-first navigation, readable message previews, clear unread states, a visible composer and predictable attachment access—not a template to copy.

The visual direction is handcrafted, restrained and editorial:
- Warm ivory surfaces rather than stark white.
- Deep forest green as the primary action colour.
- Muted sage, natural sand and restrained clay accents.
- Comfortable spacing, clear type hierarchy and calm rounded geometry.
- Custom vector line icons instead of emoji or generic AI/robotic motifs.
- No neon gradients, glow effects, pseudo-holographic effects or decorative motion for its own sake.

## Design tokens

| Token | Value | Purpose |
|---|---|---|
| Canvas | `#F4F2EB` | Main screen background |
| Surface | `#FFFEFA` | Conversation cards and input surfaces |
| Ink | `#202B27` | Primary text |
| Muted | `#626A64` | Secondary text |
| Forest | `#315B49` | Primary action and selection |
| Forest deep | `#243F34` | Emphasis surfaces |
| Forest soft | `#E8EFE9` | Supporting surface |
| Sand | `#F1E9DB` | Preview and subtle accent |
| Clay | `#985A40` | Secondary accent and caution text |
| Divider | `#E6E3DA` | Hairlines and borders |

Text colours are chosen for readable contrast on the primary light surfaces. The Android system bars and launcher mark use the same palette.

## Main navigation

1. **Chats** — searchable conversations, All / Unread / Groups filters, contact shortcuts, unread counts and pinned threads.
2. **Spaces** — shared-room overview and workspace entry points.
3. **Vault** — device-local encrypted notes. This is not the future cloud archive.
4. **Profile** — identity, security center, linked devices, Recovery Kit and privacy entry points.

## Chat experience

- Conversation header with identity indicator and clear back navigation.
- Distinct incoming/outgoing message surfaces with compact timestamps.
- Composer stays anchored to the bottom and supports multiline drafts.
- Attachment entry point groups photos, video, documents, camera and location.
- A visible preview disclosure prevents sample messages from being mistaken for sent or end-to-end encrypted content.

## Functional boundaries in this preview

| Area | Current behaviour |
|---|---|
| Inbox search and filters | Local, working against sample conversations |
| Open a conversation | Local navigation |
| Send a sample message | Appends to in-memory preview state only; not sent or synced |
| Attachment / call actions | Explain that the integration is pending |
| Spaces | Sample workspace cards; no server membership or sync |
| Private Vault | Existing local encrypted note save/list/delete flow |
| Account and security screens | UI preview; device-key status is read locally, account sign-in is not connected |
| Cloud archive | Not implemented; planned for Milestone 09 |
| Production E2EE chat | Not implemented; planned through Milestone 08 before Android integration |

## Implementation constraints

- Keep UI work isolated from the Milestone 07 backend acceptance branch.
- Do not add network access or pretend that preview controls are live services.
- Keep the Android UI responsive to small screens, IME, system bars and large text.
- Preserve the local Vault's screenshot protection.
- Run unit tests, Debug and Release builds before distributing an APK.
- Validate the result on real Android devices; CI compilation is not a substitute for tactile, layout and accessibility review.

## Next design iterations

1. Review the first redesigned APK on a physical handset for hierarchy, touch targets, keyboard overlap and density.
2. Refine empty, loading, error and long-content states from that real-device pass.
3. Add dedicated conversation detail, safety-number verification and device-management layouts as their real M08 services become available.
4. Connect the archive screens only when the M09 storage and restore API is ready.

## Preview installation

The redesigned Debug variant uses the separate application ID `org.keel.messenger.debug.ui.v2` (label: **KEEL UI v2 Preview**). It is intended to install alongside the earlier `org.keel.messenger.debug.ui` preview and the original `org.keel.messenger.debug` preview, so those existing installations and their device-local Vault data are not overwritten or removed during this UI review.


## Current preview identity

The redesigned v3 Debug variant uses the separate application ID `org.keel.messenger.debug.ui.v3` (label: **KEEL UI v3 Preview**). It is intended to install alongside the earlier v2 preview (`org.keel.messenger.debug.ui.v2`), the first redesign preview (`org.keel.messenger.debug.ui`) and the original `org.keel.messenger.debug` preview. Existing app data and local Vault contents are not overwritten or imported.
