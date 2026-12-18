---
name: Cinder
description: End-to-end encrypted pastes in a quiet dark editor.
colors:
  graphite-ground: "#0d0e10"
  panel: "#141518"
  raised: "#1b1d21"
  code-ground: "#121316"
  hairline: "#25272c"
  hairline-strong: "#34373e"
  text: "#e6e8eb"
  muted: "#a0a6af"
  faint: "#7d838d"
  signal-blue: "#8db8ff"
  signal-blue-hover: "#a8c8ff"
  signal-blue-soft: "rgb(141 184 255 / 0.14)"
  on-accent: "#0a1426"
  danger: "#ff9b9b"
  danger-soft: "rgb(255 155 155 / 0.12)"
  ok: "#a3d49b"
  warn: "#f2b880"
typography:
  page-title:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI Variable Text', 'Segoe UI', system-ui, Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "24px"
    fontWeight: 650
    lineHeight: 1.25
    letterSpacing: "-0.01em"
  headline:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI Variable Text', 'Segoe UI', system-ui, Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "22px"
    fontWeight: 650
    lineHeight: 1.25
    letterSpacing: "-0.01em"
  wordmark:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI Variable Text', 'Segoe UI', system-ui, Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "18px"
    fontWeight: 650
    lineHeight: 1.2
    letterSpacing: "-0.01em"
  reading:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI Variable Text', 'Segoe UI', system-ui, Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.7
  body:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI Variable Text', 'Segoe UI', system-ui, Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI Variable Text', 'Segoe UI', system-ui, Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "14px"
    fontWeight: 500
    lineHeight: 1
  caption:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI Variable Text', 'Segoe UI', system-ui, Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.5
  code:
    fontFamily: "ui-monospace, 'SF Mono', SFMono-Regular, 'Cascadia Code', 'JetBrains Mono', Menlo, Consolas, 'Liberation Mono', monospace"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.6
rounded:
  r-sm: "6px"
  r: "8px"
  segmented: "10px"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  2xl: "32px"
  3xl: "48px"
  pad: "clamp(16px, 3vw, 24px)"
  page: "1120px"
components:
  button-primary:
    backgroundColor: "{colors.signal-blue}"
    textColor: "{colors.on-accent}"
    rounded: "{rounded.r}"
    padding: "0 16px"
    height: "40px"
  button-primary-hover:
    backgroundColor: "{colors.signal-blue-hover}"
    textColor: "{colors.on-accent}"
  button-quiet:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.text}"
    rounded: "{rounded.r}"
    padding: "0 16px"
    height: "40px"
  button-quiet-hover:
    backgroundColor: "{colors.raised}"
  button-danger:
    backgroundColor: "{colors.danger-soft}"
    textColor: "{colors.danger}"
    rounded: "{rounded.r}"
    padding: "0 16px"
    height: "40px"
  segment:
    backgroundColor: "transparent"
    textColor: "{colors.muted}"
    rounded: "{rounded.r-sm}"
    padding: "0 14px"
    height: "32px"
  segment-selected:
    backgroundColor: "{colors.signal-blue-soft}"
    textColor: "{colors.signal-blue}"
  input:
    backgroundColor: "{colors.graphite-ground}"
    textColor: "{colors.text}"
    rounded: "{rounded.r}"
    padding: "0 12px"
    height: "40px"
  switch-on:
    backgroundColor: "{colors.signal-blue}"
    rounded: "{rounded.pill}"
    width: "44px"
    height: "26px"
  panel:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.text}"
    rounded: "{rounded.r}"
    padding: "28px"
  status-bar:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.muted}"
    typography: "{typography.caption}"
    padding: "8px 8px 8px 16px"
  code-frame:
    backgroundColor: "{colors.code-ground}"
    textColor: "{colors.text}"
    typography: "{typography.code}"
    rounded: "{rounded.r}"
---

# Design System: Cinder

## Overview

**Creative North Star: "The Quiet Editor"**

Cinder is a dark editor that is the whole page. The sender lands with the cursor in a gutter-lined writing surface, picks how long the paste lives in one bordered row beneath it, and presses one blue button. The reader gets the document full width under a slim status bar that says, in plain words, how long it lives and whether it burns. Nothing else competes: no hero, no marketing band, no illustration.

The world is built from three graphite tones, 1px hairlines, 8px corners, the platform's own UI sans and a system mono kept for code. One cool blue is the only signal colour. Security is real but undramatised: it shows up as sentences ("Encrypted in your browser before it is sent"), as status words in the bar, and as small line icons, never as padlock badges, glowing shields or terminal costume. The look was pinned by the user to the feel of a modern dark paste editor; Cinder takes that calm, not anyone's name, logo or badge.

Confirmed rejections: hacker/terminal styling, generic startup gloss, too many options on screen, and fire or ember theming despite the name.

**Key Characteristics:**
- Near-black graphite ground with one panel tone and one raised tone; depth by tone and hairline, not shadow.
- A single blue accent for the primary action, focus, selection and links.
- System UI sans for interface and reading; system mono only for code, the line gutter and links-as-data.
- Content full width inside a 1120px page; controls collapse to one column under 720px.
- Authored 1.5px line icons on a 24px grid.

## Colors

A graphite monochrome with one cool blue signal and three quiet status hues that only ever label state.

### Primary
- **Signal Blue** (#8db8ff): the primary action fill (Create paste, Copy link, Unlock, Open and delete), focus outline, the selected segmented tab (as text on Signal Blue Soft), the on state of the burn switch, checked task boxes, link text and the text caret. Hover lifts to **Signal Blue Hover** (#a8c8ff). **Signal Blue Soft** (14% blue) backs selected segments, pressed quiet buttons and the input focus halo. Text on a blue fill is **On Accent** (#0a1426).

### Neutral
- **Graphite Ground** (#0d0e10): the page, and the inside of inputs and selects so fields read as wells.
- **Panel** (#141518): every bordered container: options row, preview, result, gate cards, admin table, paste frame.
- **Raised** (#1b1d21): one step up: the viewer status bar, table headers, inline code, the brand mark tile, hover on quiet buttons.
- **Code Ground** (#121316): editor, line gutter, code blocks and plain-text pastes. It is also the syntax theme's background.
- **Hairline** (#25272c) and **Hairline Strong** (#34373e): 1px borders; strong is for interactive edges (inputs, quiet buttons, switch track) and blockquote rules.
- **Text** (#e6e8eb), **Muted** (#a0a6af), **Faint** (#7d838d): primary copy, secondary copy and labels, then placeholders, gutter numbers and list markers.

### Status
- **Danger** (#ff9b9b) on **Danger Soft**: form errors, destructive buttons, the armed delete state, the over-limit meter.
- **OK** (#a3d49b): the shield icon on the encryption assurance line and the copied state of the primary button.
- **Warn** (#f2b880): the "deleted from the server" notice in the status bar after a burn and the no-JavaScript message.

### Named Rules
**The One Signal Rule.** Blue means "act here, or this is selected." It never decorates a heading, a border at rest, or a background area larger than a control. Status hues label state only and are never used as accents.

**The Graphite Three Rule.** Surfaces use exactly Ground, Panel and Raised (plus Code Ground for code). A new container takes Panel with a Hairline border; a new tone needs a design change, not a one-off hex.

## Typography

**UI and Reading Font:** the platform system sans (-apple-system, Segoe UI Variable, system-ui, Roboto fallbacks). It keeps the editor feeling native and fast.
**Code Font:** the platform system mono (ui-monospace, SF Mono, Cascadia Code, JetBrains Mono, Menlo, Consolas fallbacks).

There is no display face. The largest interface type is a 24px page title; Markdown h1 inside pastes is 30px because it belongs to the author's document.

### Hierarchy
- **Page title** (650, 24px, -0.01em): the admin heading.
- **Headline** (650, 22px, -0.01em): result card ("Your paste is ready") and gate/error cards.
- **Wordmark** (650, 18px, -0.01em): "Cinder" in the header, with a 13px Muted tagline hidden under 720px.
- **Reading** (400, 16px, line-height 1.7): rendered Markdown. Headings inside it: h1 30px and h2 23px each with a Hairline underline, h3 19px, h4 16px, h5/h6 14px Muted; all 650 with balanced wrapping.
- **Body** (400, 15px, line-height 1.5): default page text.
- **Label** (500, 14px): buttons, segmented tabs, field labels, option names.
- **Caption** (400, 13px): status bar items, footer, meter, table headers, small buttons.
- **Code** (14px, line-height 1.6, mono): editor, gutter, code blocks, plain pastes (1.65 for plain), the share link field. Inline code is 0.86em on Raised.

### Named Rules
**The Mono Is For Code Rule.** Mono appears only where the content is code or machine data: the editor and gutter, code blocks, plain-text pastes, paste ids in admin and the share link. Labels, status and headings stay in the sans.

**The Tabular Count Rule.** Anything that counts (gutter numbers, size meter, admin table, Markdown tables) uses tabular numerals.

## Layout

A single centred column with a 1120px maximum (`--page`) and responsive side padding of 16 to 24px (`--pad`). The header and footer span the window with Hairline rules; main content sits in the column with 20px top and 32px bottom padding.

The composer is a vertical stack with 12px gaps: toolbar (segmented tabs left, Write/Preview or Language select right), the editor surface, the options row, then the submit row (assurance line left, size meter and Create paste right). The editor and preview fill the viewport: height `clamp(320px, 100dvh - 380px, 900px)`, and `clamp(200px, 34dvh, 560px)` on small screens.

The viewer is the paste frame at full column width: status bar above, content below. Rendered Markdown gets 32px top padding and 20 to 48px fluid sides; the About page caps prose at 72ch. Gate cards (password, burn confirmation, errors) are centred at 560px.

Spacing steps observed: 4, 8, 12, 16, 24, 32, 48px, with 6, 10, 14 and 28px used inside controls. One breakpoint at 720px: options stack into labelled rows, the submit button goes full width, link and unlock rows stack, the admin table becomes two-line cards, and the brand tagline hides.

## Elevation & Depth

Flat. There are no drop shadows anywhere. Depth comes from the three graphite tones and 1px hairlines: a Panel inside Ground reads as a sheet; Raised marks the strip that controls it (status bar, table head).

**Shadow Vocabulary** (only rings, never lift):
- Input focus halo (`box-shadow: 0 0 0 3px var(--accent-soft)`): selects and inputs on focus, alongside a Signal Blue border.
- Selected segment edge (`box-shadow: inset 0 0 0 1px rgb(141 184 255 / 0.35)`): the accent-tinted hairline on the selected tab.

### Named Rules
**The Hairline Rule.** Separation is a 1px Hairline border or a tone step, never a shadow. If a surface needs to feel lifted, move it one tone up.

## Shapes

Gently rounded and consistent. Containers, buttons, inputs and code frames use 8px (`--r`); small inner controls (segments, the in-field reveal button, focus outline, blocked-image chip) use 6px (`--r-sm`); the segmented track is 10px so its 4px inset keeps concentric corners with the 6px segments. Inline code uses 5px and task boxes 4px. The burn switch is the only pill.

Borders are always 1px solid, except: dashed Hairline Strong for empty states (admin empty, blocked images), a 3px left rule on blockquotes, and a 1.5px edge on task boxes.

Icons are authored line drawings on a 24px grid, stroked at 1.5px with round caps and joins, rendered at 18px (16px inside buttons, status items and fields). The brand mark is the document icon drawn in Signal Blue inside a 36px Raised tile with a Hairline border.

## Components

### Buttons
Calm, solid, 40px tall, 8px radius, 14px Label weight, 8px icon gap; press nudges down 1px.
- **Primary** (Signal Blue fill, On Accent text, 600 weight): one per view. Hover lightens to Signal Blue Hover. The composer's Create paste grows to 44px with 22px side padding. After copying, it turns OK green with a check icon ("Copied").
- **Quiet** (Panel fill, Hairline Strong border, Text): secondary actions (Open paste, New paste, Raw, New). Hover goes to Raised; pressed (`aria-pressed`) takes a Signal Blue border on Signal Blue Soft.
- **Danger** (Danger Soft fill, 35% danger border, Danger text): destructive actions. Small admin delete buttons (32px, 13px) arm on first click, turning Danger-edged, and delete on the second.
- **Disabled/busy**: 65% opacity with a progress cursor.

### Segmented tabs
A 4px-inset Panel track with a Hairline border and 10px radius holding 32px segments. Resting segments are Muted text on transparent, Text on hover. The selected segment is Signal Blue text on Signal Blue Soft with an inset accent-tinted hairline. Used for Markdown | Code | Text and Write | Preview; under forced colours the selection draws a Highlight outline.

### Inputs and selects
40px wells on Graphite Ground with a Hairline Strong border and 8px radius; placeholders in Faint. Hover lifts the edge to Hairline Hover (`--line-hover`, #474b53); focus swaps to a Signal Blue border plus the 3px Signal Blue Soft halo. Selects carry an authored chevron in Muted. The password field holds a 32px in-field reveal button that turns Raised when pressed. The share link field is mono in Signal Blue, 44px tall.

### Switch
44 by 26px pill on Raised with a Hairline Strong edge and an 18px Muted thumb. On: Signal Blue track, On Accent thumb, 180ms slide.

### Panels and cards
Panel fill, Hairline border, 8px radius. Variants: options row (14px 16px padding, 12 by 32px gaps), result card (28px padding, 16px gaps, the one entrance animation), gate card (560px, 32px padding, a 28px Signal Blue icon above a 22px headline), admin table, and the inline form error (Danger Soft with a danger-tinted border).

### Editor (signature)
A two-column grid on Code Ground: a right-aligned line gutter (Faint numbers, tabular, current line in Text, Hairline right rule) sized to the digit count, and a borderless textarea at 14px/1.6 mono with 12px 16px padding. The frame border steps to Hairline Strong on focus-within. Wrapped mode switches to 15px/1.65 mono with a hidden mirror keeping gutter rows aligned.

### Viewer status bar (signature)
A Raised strip under the paste frame's top edge: caption-size status items with 16px icons (the first item, the paste type, in Text and 500 weight; the post-burn deletion notice in Warn) and compact 34px, 13px buttons at the right: Raw (quiet, toggles pressed), Copy (primary, the view's one blue action) and New (quiet). On small screens the buttons share the full width.

### Markdown and code rendering
Reading type at 16px/1.7 on Panel. Code blocks sit on Code Ground with a Hairline border, 8px radius and 16px 18px padding; a language label in 12px Faint sans sits top right. Tables use Hairline cells, Raised headers and a barely-there zebra. Task lists use authored boxes that fill Signal Blue with an On Accent check. Remote images are replaced by a dashed "blocked image" chip. Syntax colours come from Cinder's own theme on Code Ground: violet keywords, green strings, amber numbers and properties, blue functions, cyan types, rose tags, italic grey comments, every token at 4.5:1 or better.

### Navigation
Header: wordmark left, one quiet Muted text link ("How it works") right, 36px hit height, Text on hover or when current. Footer: 13px Faint line with Muted links, above a Hairline rule.

## Do's and Don'ts

### Do:
- **Do** keep one primary (blue) button per view and Signal Blue (#8db8ff) for the primary action, focus, selected tabs, the on switch, checked tasks and links.
- **Do** build every container as Panel (#141518) with a 1px Hairline (#25272c) border and 8px radius.
- **Do** state security in plain sentences and status words, with at most a small 1.5px line icon beside them.
- **Do** keep mono for code, the gutter, paste ids and the share link only.
- **Do** keep the editor filling the viewport and the reader's content full width.
- **Do** use the 320ms rise (cubic-bezier(0.16, 1, 0.3, 1)) only for the result card, and keep interface transitions at 150 to 180ms; everything collapses to 1ms under reduced motion.
- **Do** draw new icons on the 24px grid with one 1.5px round stroke.

### Don't:
- **Don't** add drop shadows; use a tone step or a hairline.
- **Don't** add padlock badges, glowing shields, starfields, matrix rain, green-on-black terminal styling or "military-grade" copy.
- **Don't** use fire, ember or warm-gradient theming for the Cinder name.
- **Don't** add a marketing hero, feature grid or extra options to the composer; one options row is the whole settings surface.
- **Don't** introduce a second accent or tint large areas blue.
- **Don't** add a display typeface or headings above 24px in the interface.
