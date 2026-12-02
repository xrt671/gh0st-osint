# ADR 0004 — UI with React 19 + TypeScript + Vite

- Status: accepted

## Decision

- React 19, TypeScript in strict mode, Vite.
- Router: TanStack Router (typed routes). Engine data: TanStack Query. UI state: Zustand.
- Styling: Tailwind CSS 4 with our own tokens; accessible Radix primitives where needed.
- Lint and formatting: Biome (a single tool). Tests: Vitest + Testing Library.
- Package manager: **npm** (the draft proposed pnpm; npm ships with Node and
  avoids an extra tool with no relevant advantage for a single package).
- Fonts bundled locally (`@fontsource-variable/*`), no CDN.

## Alternatives

- Svelte 5 / SolidJS: lighter, smaller ecosystem for graphs and tables.
- Leptos (Rust/WASM): same language, but an immature ecosystem for the UI we need.

## Consequences

The graph (the heavy part) is rendered with WebGL outside the React cycle, so React's overhead is
not decisive.
