# Distribution

Decision: [ADR 0010](adr/0010-distribution-and-updates.md).

| System | Format | Updates |
|---|---|---|
| Windows 10/11 | **NSIS installer** (`GH0ST_x.y.z_x64-setup.exe`, per user, no administrator rights); optional MSI (`.msi`, for managed deployments) | Built in, signed, with confirmation |
| Arch Linux | **AUR** `gh0st-osint` (builds from source) | `pacman`/AUR helper; the built-in updater is disabled |
| Linux | AppImage | Built in, signed, with confirmation |
| Debian/Ubuntu, Fedora/openSUSE | `.deb`, `.rpm` | Built in (installs the new package with `pkexec`) or through the system package manager |

Every package includes `LICENSE` (Apache 2.0), `NOTICE` and `THIRD-PARTY-NOTICES.txt` (licenses of
the fonts, crates and npm packages). On Windows they sit next to the executable; on Arch, in
`/usr/share/licenses/gh0st-osint/`.

## Updates

- **Startup check, can be turned off.** When GH0ST opens, the main window checks once for a new
  version and, if there is one, shows a notice with "Install and restart". It can be turned off
  in **Settings → Updates → Check for updates when GH0ST starts** (for example, for
  investigations that must not generate traffic to github.com); the "Check for updates" button
  remains available. A failed automatic check is not shown. There are no periodic checks.
- **Through the configured network.** The check and the download go through the Settings proxy,
  or direct if there is none. Never through the system proxy.
- **Signed.** Every updater package carries a minisign signature. The public key is in
  `src-tauri/tauri.conf.json` (`plugins.updater.pubkey`); a package with an invalid signature is
  rejected before installation.
- **With confirmation.** The version and its notes are shown, and it is only installed after
  clicking "Install and restart".
- **Distribution packages.** When built with `GH0ST_UPDATER_DISABLED=1` (the PKGBUILD does this),
  the update commands answer "updated by the package manager".
- **Only the installed copy.** A binary without a packager marker (built by hand, `tauri dev`)
  never updates itself; Settings says so. On Linux, with `.deb`/`.rpm` GH0ST first checks that the
  running executable is the packaged one (`/usr/bin/gh0st`): if it is another copy, updating the
  package would not change what the user opens, so nothing is installed and the error names the
  running path. After installing, it checks that `dpkg`/`rpm` reports the new version, or for an
  AppImage that the rewritten file is the downloaded one; otherwise it reports the update as not
  applied instead of restarting into the old version.
- The WebView has no permissions on the plugin: only our own `check_for_update` and
  `install_update` commands.
- The server is `releases/latest/download/latest.json` in the GitHub repository. It requires the
  repository (or its releases) to be public.

## Publishing a version

1. Bump the version in `package.json`, `Cargo.toml` (`workspace.package.version`) and
   `src-tauri/tauri.conf.json`, and regenerate the notices: `npm run notices`.
2. `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. The `release.yml` workflow:
   - checks that the three versions match the tag and that the notices are up to date;
   - creates a single **draft** release for the tag (or reuses the draft of an earlier attempt;
     it stops if that version is already published), so every build uploads to the same one;
   - builds on Windows and on Ubuntu 22.04 (minimum glibc for the AppImage and the `.deb`);
   - signs the updater packages and, if a certificate is available, the installers with
     Authenticode;
   - uploads the installers to the draft; `latest.json` gathers the platforms of every build;
   - adds `SHA256SUMS.txt`, the CycloneDX SBOM (`gh0st-vX.Y.Z-sbom.cdx.json`) and the `PKGBUILD`
     with the source checksum (`SKIP` while the repository is private);
   - if an AUR key is configured, publishes the `PKGBUILD` to the AUR.
4. Review the draft and publish it by hand. Until then, the updater does not see it.

### Repository secrets

| Secret | Required | Use |
|---|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | Yes | Updater minisign private key (contents of the `.key` file) |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Yes | Its password |
| `WINDOWS_CERTIFICATE` | No | Code-signing certificate (PFX in base64) |
| `WINDOWS_CERTIFICATE_PASSWORD` | No | PFX password |
| `AUR_SSH_PRIVATE_KEY` | No | SSH key of the AUR account that maintains `gh0st-osint` |

**The updater private key must never be lost or leaked.** If it is lost, existing installations
will not accept any future update (users would have to reinstall by hand). If it leaks, someone
could sign fake updates: a version with a new public key must be published and users told to
reinstall.

Without an Authenticode certificate the Windows installers work, but SmartScreen warns about an
"unknown publisher". Integrity is still guaranteed by `SHA256SUMS.txt` and the updater signature.

## Verifying a download

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing       # Linux
```

```powershell
Get-FileHash .\GH0ST_0.1.0_x64-setup.exe -Algorithm SHA256   # Windows: compare with SHA256SUMS.txt
Get-AuthenticodeSignature .\GH0ST_0.1.0_x64-setup.exe        # if signed with Authenticode
```

## Building locally

```sh
npm ci
npm run tauri build                       # installers without updater artifacts
```

With signed updater artifacts (as in CI):

```sh
export TAURI_SIGNING_PRIVATE_KEY="$(cat ~/.tauri/gh0st-updater.key)"
export TAURI_SIGNING_PRIVATE_KEY_PASSWORD="…"
npm run tauri build -- --config src-tauri/tauri.release.conf.json
```

Output in `target/release/bundle/` (`nsis/`, `msi/`, `appimage/`, `deb/`, `rpm/`).

The AUR package is tested with `makepkg -si` in `packaging/aur/` (it needs the published tag to
download the source). CI validates the syntax, the metadata (`.SRCINFO`) and `namcap`.
