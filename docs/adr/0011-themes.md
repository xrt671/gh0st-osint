# ADR 0011 — Light and dark themes

- Status: accepted

## Context

GH0ST shipped with a single dark interface. Analysts work long sessions in very different
environments (daylight offices, night shifts, projectors), so the interface needs two complete,
equally finished themes, switchable at runtime, without a flash of the wrong theme at startup and
without duplicating styles per component.

## Decision

- **Tokens, not per-component styles.** Every color is a CSS custom property in
  `ui/styles/index.css`, defined once for `[data-theme="dark"]` (also `:root`, the default) and
  once for `[data-theme="light"]`. `@theme inline` exposes them to Tailwind (`bg-surface-1`,
  `text-danger`, `bg-cat-domain`…). Because utilities resolve the variable on each element, any
  subtree with `data-theme` renders that theme (used by the previews in Settings).
- **Semantic tokens.** Surfaces, text, the burgundy brand accent (`accent` fills with white text,
  `accent-ink` on surfaces), states (`danger`, `warning`, `success`, `info`, `inferred`) and one
  color per information category (`cat-*`). Components never use raw hex values; the graph canvas
  (WebGL) reads the same tokens at runtime and re-reads them when the theme changes.
- **Category palette validated, not eyeballed.** The seven category colors pass, in both themes,
  the lightness band and chroma floor checks, protanopia/deuteranopia separation between
  neighbors (ΔE ≥ 8, OKLab) and ≥ 3:1 contrast against the surface. Text tokens are ≥ 4.5:1.
  Color never carries meaning alone: states and categories always come with an icon, a label or a
  legend that doubles as a table.
- **Preference**: Light, Dark or System, stored with the other interface preferences
  (`localStorage`) and synced across windows. Default: Dark (the look of earlier versions).
- **No flash at startup.**
  - `public/theme-init.js`, loaded synchronously in `<head>` (an external file because the CSP
    only allows our own scripts), sets `data-theme` before the first paint.
  - The native side keeps a copy of the preference in `<config>/appearance` (`set_appearance`),
    because Rust cannot read `localStorage`. The main window is created hidden, gets its theme's
    background and title-bar theme in `setup`, and is only then shown. Detached windows are created
    with the same background. `tauri-plugin-window-state` no longer restores visibility, so it
    cannot show the window early.
- Theme changes cross-fade colors for 160 ms, disabled with `prefers-reduced-motion`.

## Alternatives

- **Tailwind `dark:` variants**: every component would carry both palettes, doubling the classes
  and making a third theme or a palette change a sweep through the whole interface.
- **Inline script in `index.html`**: blocked by the CSP (`script-src 'self'`) unless we add hashes
  by hand; an external file needs no CSP change.
- **Showing the window from the interface once it has painted**: the window could stay hidden
  forever if the interface failed to load; showing it from Rust after applying the background does
  not depend on the WebView.

## Consequences

- New colors are added as tokens in both theme blocks; reviewers should reject raw hex values in
  components.
- Exported reports (`ghost-report`) keep their own print-oriented styling, independent of the
  interface theme.
