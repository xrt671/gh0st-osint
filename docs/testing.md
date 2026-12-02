# Testing

| Type | Where | How |
|---|---|---|
| Unit and integration (Rust) | `crates/*/src`, `crates/*/tests` | `cargo test --workspace` |
| Interface (jsdom) | `ui/**/*.test.ts(x)` | `npm test` |
| **E2E** (Chromium) | `e2e/` | `npm run e2e` |
| Against real services | `crates/ghost-engine/tests/live.rs` | `cargo test -p ghost-engine --test live -- --ignored --nocapture` |
| **Performance** | `crates/ghost-store/tests/perf.rs` | `cargo test -p ghost-store --release --test perf -- --ignored --nocapture` |
| **Fuzzing** | `fuzz/` | `cargo +nightly fuzz run analyze` (Linux; weekly in CI) |
| Dependencies | `deny.toml`, `package-lock.json` | `cargo deny check`, `npm audit` |

## E2E

Playwright serves the **production build** with `vite preview`, applying the **same CSP** declared
in `src-tauri/tauri.conf.json`. The Tauri IPC bridge is replaced with fixed responses
(`e2e/mock-tauri.ts`). This tests what jsdom cannot:

- the WebGL graph and its layout in a worker (900 entities);
- lazy loading of the sections;
- the CSP: any violation or page error fails the test;
- cross-page flows.

They do not test the Rust engine, which has its own tests, nor the integration with the operating
system (dialogs, keychain). That is verified by hand in the application.

## Performance

Synthetic investigation with 6,000 domains: about 30,000 observations and 30,000 relationships.
Reference on a laptop, release build:

| Operation | Time |
|---|---|
| Ingesting 30,500 observations | ~5 s |
| Closing a run + inference | < 1 s |
| Graph (5,000 edges) | ~0.35 s |
| Provenance of an entity with 6,000 relationships | ~0.2 s |
| Report data | ~0.25 s |

The test fails if an operation takes an order of magnitude longer than expected, for example
because of a query without an index: before schema v6, provenance took 20 s.
