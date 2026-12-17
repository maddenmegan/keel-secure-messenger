# KEEL Experience System v2

**Product promise:** Private by principle. Continuous by design.

This is an original KEEL design system. It borrows no competitor's visual language. Familiar Android patterns may be used where they reduce friction, but the identity, composition, visual motif and trust interactions belong to KEEL.

## 1. Product feeling

KEEL should feel like discovering a calmer, more considered place for conversations: distinctive at first glance, comfortable after ten minutes, and dependable after months of use.

The desired emotional sequence:
1. **Curiosity:** a recognisable, ownable visual signature.
2. **Clarity:** the user immediately understands where conversations, people, spaces and private files live.
3. **Confidence:** security claims are visible, specific and never exaggerated.
4. **Continuity:** the user's identity and retained content are designed to survive device changes (implemented only when M08/M09 services are ready).

Avoid gamified streaks, fake presence, fake verification, manipulative urgency, decorative security theatre and excessive motion.

## 2. Original KEEL signature: The Keelline

The Keelline is a restrained line-and-node motif inspired by the structural keel of a vessel—not an anchor, ship illustration or nautical theme.

It represents continuity and dependable structure:
- On Chats, a fine connected line can link the user's circle without looking like a generic social-media story strip.
- In a conversation, a subtle date/message rail can make history feel continuous.
- In Security, nodes can represent real devices and verified key relationships.
- In Vault/Archive, the line can connect local storage, encrypted archive and restore states once those services exist.

Rules:
- Use one deliberate line with a small number of purposeful nodes.
- The line must encode real relationships or navigation, not decorate empty space.
- Use ink, sage and forest tones; no neon glow, gradients or pulsing unless a real status changes.
- Never use a node to imply that a person/device is online or verified unless the backend/crypto state proves it.

The KEEL monogram should be a custom structural K mark, not a generic lowercase letter in a rounded square.

## 3. Visual language

Keep the established warm mineral palette as the base:
- Canvas: #F4F2EB
- Surface: #FFFEFA
- Ink: #202B27
- Muted: #626A64
- Forest: #315B49
- Deep forest: #243F34
- Soft sage: #E8EFE9
- Sage: #8FA796
- Sand: #F1E9DB
- Clay: #985A40
- Divider: #E6E3DA

Use type to create personality rather than shrinking metadata or overusing letter spacing:
- Display: 30–34sp, editorial character, used sparingly.
- Page title: 27–30sp.
- Section title: 14–16sp.
- Main body: 14–16sp.
- Secondary body: 12–13sp.
- Metadata: 10–11sp, only for genuinely secondary information.
- Prefer 48dp minimum interactive targets; keep the visible icon itself visually balanced.

Composition:
- Prefer open, content-led lists over stacking every item into a card.
- Use a single featured surface when it gives real hierarchy; avoid identical-card repetition.
- Use deliberate asymmetry and whitespace, not large empty gaps.
- Distinguish navigation, actions, content and status through consistent rules.
- Maintain a clear high-contrast reading surface.

## 4. Interaction principles

- Every visible affordance must work or be explicitly marked as unavailable/planned.
- Every screen needs empty, loading, error, and long-content behaviour.
- New local preview messages must not look delivered, synced or encrypted.
- Verification, device trust and archive status must be sourced from real state; sample data must be labelled.
- Keep the keyboard, composer and navigation safe around Android system bars and display cut-outs.
- Use meaningful motion for state transitions, not constant ambient animation.
- Respect system font scaling, reduced motion and dark theme.
- On larger windows, adopt a list-detail layout rather than stretching a phone column.

## 5. Screen architecture

### Chats
- The circle is a connected Keelline, not a row of decorative story bubbles.
- Conversations remain the primary content; search and filters are obvious but quiet.
- Each row prioritises identity, message preview, time and unread state.
- Pinning, unread and group states must be distinguishable without relying on colour alone.

### Conversation
- A clean identity header, explicit trust state, readable messages and anchored composer.
- Incoming/outgoing messages have restrained but unmistakable hierarchy.
- Local preview state is visibly different from sent, delivered and read state.
- Attachments use a bottom sheet with clearly labelled real or preview actions.
- Support reply, media, voice, file, link, location, failed-send and offline states as the transport layer arrives.

### Spaces
- Show recent meaningful activity and the reason to return, not just repeated large cards.
- Feature the active workspace; keep others compact.
- Tasks, decisions, files and member updates appear only when backed by real functionality or labelled sample content.

### Identity and security
- Sign-in/onboarding is separate from Profile.
- Profile describes the user's identity and account state.
- Security Center describes verified devices, sessions, key changes and recovery readiness.
- A green dot is not a security model. Use explicit states and explain the meaning.

### Vault and Archive
- Vault is device-local private storage.
- Cloud Archive is a separate encrypted continuity product with upload, retention, restore and device-change flows (Milestone 09).
- Do not imply that local Vault notes are already cloud-backed.

## 6. Retention without dark patterns

KEEL should earn return visits through durable value:
- A frictionless, reliable conversation experience.
- Useful Spaces that make ongoing projects easier to manage.
- Trust controls that reduce uncertainty instead of demanding attention.
- A long-term archive and straightforward device migration, once M09 is implemented.
- Fast search, stable sync, graceful offline behaviour and predictable notifications.

Do not manufacture hype through streaks, fake activity, red-dot inflation, forced invitations or fear-based recovery prompts.

## 7. Quality gates

A screen is not complete until:
- System bars, cut-outs, keyboard and gesture navigation are tested.
- Text remains readable at increased system font scale.
- Interactive targets are at least 48dp where practical.
- Empty/error/loading/long-content states are reviewed.
- TalkBack labels and focus order are checked.
- Light and dark themes are checked.
- No demo state can be mistaken for cryptographic trust or a network receipt.
- Build, unit tests and physical-device smoke tests pass.

The aspiration is 10/10 in each quality dimension. This is a quality target, not a claim that a score can be objectively guaranteed. Product quality is re-evaluated using usability tests, accessibility checks, stability and retention evidence.

## 8. Adaptive navigation and multi-pane behaviour

- **Compact (<600dp):** bottom navigation and full-screen conversation flow.
- **Medium (600–839dp):** navigation rail with one primary content pane.
- **Expanded (>=840dp):** navigation rail plus a persistent conversation list and a selected conversation pane.
- Selecting a different destination clears the selected chat so the destination state is never hidden behind an old conversation.
- Expanded empty-chat state should invite the user to select a conversation without pretending that any network data is connected.
- Pane widths should preserve readable message measure; never stretch message bubbles across the full tablet canvas.

Adaptive layout is part of the product, not a scaled-up phone mockup.
- On medium/expanded single-pane destinations, constrain reading content to a centered maximum width of 760dp; do not stretch forms or workspaces across a wide tablet canvas.


## 9. Release validation matrix

The current automated Android workflow covers unit tests, Debug assembly, Release assembly and a Debug APK artifact. It does **not** physically validate the following; these remain required before calling the UI production-ready:

| Environment | Required manual check |
|---|---|
| Compact phone, portrait | status bar, navigation gestures, keyboard/composer, one-hand reach |
| Compact phone, landscape | header/action collision, composer height, scroll |
| Medium window / foldable | navigation rail, resize transitions, state preservation |
| Expanded tablet | conversation list + chat split, long names/messages |
| Dark theme | surfaces, avatars, badges, input fields, sheets and system bars |
| Large font scale | no clipped names, actions or form labels |
| TalkBack | semantic names, focus order, actionable controls |
| Vault | screenshot protection and local encrypted note save/list/delete |

## 10. First-run onboarding and account identity preview

The first-run experience introduces KEEL before asking for account details. It should earn curiosity through its own language and clarity, not pressure the user into registration.

### Flow
1. **Welcome:** introduce the Keelline, privacy promise and continuity direction. Offer both account-setup preview and direct exploration.
2. **Identity:** support a username plus optional linked phone identifier; a linked phone is a second sign-in route. Phone discovery is a separate privacy choice, off by default, and can only be enabled when a valid phone value is present.
3. **Review:** show a masked phone value and discovery choice; explain the distinction between account sign-in identifiers and the planned recovery key.

### Privacy constraints
- The current build is a design preview: only dummy values should be entered.
- Username and phone validation happens locally in memory only.
- A non-sensitive local preference remembers that the welcome screen was dismissed; username and phone values are never saved.
- No OTP is sent, username is not reserved, and account is not registered.
- No password or recovery secret is requested in the preview.
- The real recovery flow is a Milestone 08 dependency; onboarding must not imply that a recovery key is already generated.
- Phone discovery defaults off. A future real implementation must enforce this choice server-side before showing account discovery as available.

### Quality gates
- Back navigation returns to the previous onboarding step; skipping enters the local app preview.
- Profile's account setup action opens the identity preview flow.
- Username and optional international phone formatting are unit-tested.
- First-run content respects safe system insets, dynamic font sizing and light/dark palette.
