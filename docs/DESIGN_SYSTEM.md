# Keel design system — first direction

**Working codename only.** This is a UI direction for review, not a final brand system.

## Intent

A calm, editorial workspace for conversations. It should feel deliberately typeset and product-designed, not like a default component library skin or a collage of floating cards.

## Tokens

| Token | Value | Use |
|---|---|---|
| Paper | `#F4F2EC` | Main canvas |
| Surface | `#FCFBF8` | Interactive surfaces |
| Ink | `#171A1F` | Primary text |
| Muted | `#777B80` | Secondary text |
| Line | `#E2E0D9` | Dividers / outlines |
| Cobalt | `#3857D6` | Primary action / selected state |
| Green | `#347A62` | Verified / positive state only |
| Coral | `#C56A52` | Attention / warning state only |

## Layout rules

- 4 dp base spacing unit; 8 dp rhythm.
- 22 dp horizontal page gutter in the first phone layout.
- 10–16 dp shape radius; avoid nesting rounded cards inside rounded cards.
- One strong screen title, one supporting sentence, then content.
- Prefer dividers and typography over repeated cards.
- Navigation labels stay visible; icons are not decorative.
- Sample data is always labelled as sample / preview.

## Typography

- UI: platform sans-serif.
- Large headings: 31 sp, semi-bold, slightly tight tracking.
- Body: 12–14 sp with comfortable line height.
- Metadata: 9–10 sp, restrained letter spacing; do not use tiny text for critical security states.

## Interaction rules

- Touch targets should be at least 48 dp where practical.
- Never communicate security state only through color.
- Reduce-motion and font scaling must be tested.
- Error and offline states must be designed before backend connection.
- No automatic cloud AI fallback for private content.
