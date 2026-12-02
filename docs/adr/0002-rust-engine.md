# ADR 0002 — Rust engine

- Status: accepted

## Context

The engine makes network requests, parses untrusted responses and files, persists data and
correlates it. It must integrate with Tauri and be safe against hostile input.

## Decision

Rust, in the same process as Tauri, organized as a workspace of crates with clear boundaries.

## Alternatives

- **Python**: better OSINT ecosystem, but requires a sidecar (a second runtime, fragile packaging
  with PyInstaller, another IPC channel to protect).
- **Go**: good networking ecosystem, also as a sidecar.
- **TypeScript/Node**: would imply a sidecar or Electron.

## Consequences

- Hostile files are parsed in a memory-safe language.
- A single binary and a single backend language.
- Higher initial cost; some capabilities (e.g. exotic metadata formats) take more work than in
  Python. ExifTool remains a possible optional integration in the future, not the foundation.
