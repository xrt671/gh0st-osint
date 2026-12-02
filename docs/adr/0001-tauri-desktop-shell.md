# ADR 0001 — Tauri 2 as the desktop shell

- Status: accepted

## Context

GH0ST must be an installable desktop application on Windows 10/11 and Linux (Arch), prioritizing
security, performance and low resource usage.

## Decision

Tauri 2.

## Alternatives

- **Electron**: identical rendering on every platform, but ~100 MB installers, more RAM and a
  larger attack surface (Node + Chromium).

## Consequences

- Small installers, Rust backend, capability system per window and command.
- The web engine varies: WebView2 (Chromium) on Windows and WebKitGTK on Linux. Both must be
  tested, especially the WebGL graph on Arch (Wayland/NVIDIA, DMABUF).
- Minimal plugins: `plugin-fs` and `plugin-shell` are not used; file access goes through our own
  Rust commands, with paths chosen by the user in a dialog.
