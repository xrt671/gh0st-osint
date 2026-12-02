# ADR 0007 — Report generation

- Status: accepted

## Decision

One engine per format:

- JSON: `serde`, with a versioned schema.
- HTML: `minijinja` with autoescaping enabled.
- PDF: Typst embedded as a library.

## Alternatives

- Printing HTML from the webview: Tauri offers no consistent print-to-PDF across platforms.
- `printpdf` / `genpdf`: low level or poorly maintained.

## Consequences

Typst adds several MB to the binary in exchange for professional typography and declarative
templates without a browser.

## Implementation

- `ghost-report` uses typst 0.15 with its own closed `World`: only `main.typ` and `data.json`,
  fonts from `typst-assets`, no access to disk, packages or network. Data is read with
  `json("data.json")` and never interpolated into the markup.
- minijinja 3 with HTML autoescaping forced for every template.
- Details in [`docs/modules/reports.md`](../modules/reports.md).
