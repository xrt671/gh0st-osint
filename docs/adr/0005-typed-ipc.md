# ADR 0005 — Typed IPC with tauri-specta

- Status: accepted

## Context

The UI and the engine exchange complex structures. Maintaining the types by hand in both Rust and
TypeScript leads to silent drift.

## Decision

- Tauri commands are annotated with `specta`, and `tauri-specta` generates `ui/bindings.ts` in
  development builds.
- `ui/bindings.ts` is committed to git so the UI compiles without running the backend, and CI
  checks that it is up to date.
- Engine errors are serialized as a dedicated type (`AppError`) with a stable code and a message;
  never as loose strings.

## Accepted risk

`tauri-specta` 2.x is still published as a release candidate (`2.0.0-rc.*`). The exact version is
pinned in `Cargo.toml` and upgraded explicitly. If the project were abandoned, the alternative is
to maintain the types by hand with contract tests; the impact is limited to the
`src-tauri/src/commands` layer.
