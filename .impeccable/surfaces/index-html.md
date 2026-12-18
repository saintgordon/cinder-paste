---
version: 1
slug: "index-html"
primary_target: "index.html"
related_targets: []
---

# Surface brief: Cinder app (composer, viewer, admin)

- Scope: index.html SPA with three views: composer (/), viewer (/p/:id), admin (/admin).
- Mode: Operate. Code-led.
- Audience: anyone sharing notes, Markdown, code or a one-time secret by link.
- Job: write, set expiry/burn/password, get a link in seconds; open a link and read rendered content.
- Constraints: user pinned the look ("It should feel and look like octopaste"); reader sees "The content, full width" with a slim status bar; avoid hacker/terminal, generic startup, too many options, fire/ember theming. Do not copy OctoPaste's name, logo, lock-icon badge or starfield.

## Direction contract

THESIS: A quiet dark editor that is the whole page: write, pick how long it lives, share. Refuses the category's padlock theatre and the marketing hero; security shows up as plain status words, never as costume.

OWN-WORLD: Near-black graphite ground (#0d0e10) with one raised panel tone, hairline 1px borders, 8px radii, system UI sans with system mono only for code and the line gutter. One cool accent (muted blue) reserved for the primary action, focus and the selected tab. Line icons in one 1.5px stroke.

STORY: The sender lands in the editor with the cursor ready, chooses Markdown/Code/Text, sets expiry and burn in one row below, optionally a password, presses Create and gets a link to copy. The reader opens the link and sees the document full width, with a slim bar saying how long it lives and whether it burns.

FIRST VIEWPORT: Slim header (wordmark left, Admin-free; small "How it works" link right). Segmented tabs Markdown | Code | Text with Write/Preview or Language select on the same row. Editor with line gutter fills the viewport height. One bordered options row under it: Expires in select, Burn after read switch, Password field. Create paste button bottom right in the accent.

FORM: pinned. seed: none (pinned) "It should feel and look like octopaste"

FINISH: "unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance"
