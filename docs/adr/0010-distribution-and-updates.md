# ADR 0010 — Distribution and updates

- Status: accepted (revised 2026-12-02)

## Context

GH0ST is an investigation tool. An updater that contacts a server reveals that the tool is in
use, from which IP and with which version, and it may do so without going through the proxy the
investigator configured. At the same time, an updater is the most direct channel for delivering
code to every machine, so it has to be signed.

## Decision

- **Installers built with the Tauri bundler** on native CI per system: per-user NSIS (primary)
  and MSI on Windows; AppImage, `.deb` and `.rpm` on Linux (Ubuntu 22.04, for glibc
  compatibility). Draft release, published manually.
- **AUR from source** (`gh0st-osint`). A `-bin` package repackaging the `.deb` would ship with the
  updater enabled; building from source disables it with `GH0ST_UPDATER_DISABLED`, and updates
  arrive through `pacman`.
- **Tauri updater (`tauri-plugin-updater`) with minisign signatures**:
  - Startup check enabled by default and switchable off in Settings (so fixes reach everyone),
    plus the manual button; no periodic checks. Installing always requires confirmation.
    (Revised on 2026-12-02: it used to be on request only.)
  - Through the Settings proxy, or direct; no `system-proxy`.
  - The WebView has no permissions on the plugin; two of our own commands, typed and auditable.
  - The signature is always verified, also over HTTPS.
- **Optional Authenticode**: if a certificate is present in the secrets, the installers are
  signed; otherwise they are published unsigned and CI emits a warning.
- **Integrity and supply chain**: `SHA256SUMS.txt` and a CycloneDX SBOM in every release.
  `THIRD-PARTY-NOTICES.txt` is generated from `cargo metadata` and `package-lock.json`, ships
  inside every package, and CI fails if it is out of date.

## Alternatives

- On-request checks only (the original decision): best for OPSEC, but most users would never
  check and would stay on versions with known bugs. Kept as an option by turning off the startup
  check.
- Manual downloads only, no updater: simpler, but people stay on versions with security bugs.
- A `-bin` AUR package: installs faster, but needs another mechanism to disable the updater at
  runtime.

## Consequences

- The updater private key is critical: if it is lost, there are no more updates; if it leaks,
  fake updates can be signed. It lives outside the repository (CI secret and the maintainer's
  copy).
- The updater needs the releases to be public.
- The AUR installation compiles Rust and the interface on the user's machine (several minutes).
