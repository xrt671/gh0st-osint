# GH0ST

[![Latest release](https://img.shields.io/github/v/release/xrt671/gh0st-osint?label=release)](https://github.com/xrt671/gh0st-osint/releases/latest)
[![CI](https://github.com/xrt671/gh0st-osint/actions/workflows/ci.yml/badge.svg)](https://github.com/xrt671/gh0st-osint/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
![Platforms: Windows and Linux](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-informational)

**A desktop OSINT and cyber intelligence workbench where every piece of data can prove where it
came from.**

GH0ST investigates domains, IP addresses, certificates, email, documents, organizations and threat
indicators from public sources and official APIs. It keeps the original evidence of every
finding, rates each source, separates what was observed from what was inferred, and lets you
decide how much noise your investigation is allowed to make. Everything stays on your machine.

![GH0ST relationship graph, dark theme](docs/images/graph-dark.png)

## Why GH0ST

- **Evidence, not just results.** Every fact links back to the source that reported it, when, and
  the original response, stored unmodified with its SHA-256. Reports carry that chain with them.
- **Inferences are never presented as facts.** Relationships are marked as observed, corroborated
  by independent sources, verified by you, inferred, disputed or refuted. Inferences come from
  deterministic rules that explain themselves, and you verify, dispute or refute each one.
- **Sources have a reputation.** Each source has a reliability grade on the Admiralty scale (A–F)
  and an independence group, so two reports from the same provider do not count as corroboration.
- **OPSEC by design.** Each investigation has a profile: **Strict** (third-party sources only, no
  DNS lookups of the target), **Standard** (adds DNS) or **Active** (allows direct contact, such
  as a TLS handshake). Modules that would break the profile are skipped. All traffic can go
  through a proxy, Tor included.
- **Private and local.** No account, no cloud, no telemetry. Investigations are portable `.gh0st`
  files with a hash-chained activity log; API keys live in the system keychain.
- **Minimal by default.** GH0ST does not collect registrant contacts, the names of people behind
  IP blocks, or executives and shareholders, and breach checks show exposure only, never
  passwords.

## What it can do

| Module | What you get |
|---|---|
| **Domain Intelligence** | DNS over HTTPS, registration data (RDAP, falling back to WHOIS), subdomains from Certificate Transparency |
| **IP Intelligence** | Network block and holder (RIR RDAP), ASN (Team Cymru, RIPEstat), confirmed reverse DNS, offline geolocation |
| **Certificate Intelligence** | Certificate inventory from CT logs (CertSpotter, crt.sh), related domains through SANs, TLS handshake with the Active profile |
| **Email Intelligence** | Address analysis, mail security posture (MX, SPF, DMARC, MTA-STS, TLS-RPT, BIMI, DKIM), breach exposure (Have I Been Pwned) and password checks by k-anonymity |
| **Metadata Analysis** | EXIF, XMP, PNG, PDF (including earlier revisions), Office and OpenDocument metadata, hashes and sensitive-information hints; files are parsed read-only in an isolated process |
| **Organization Intelligence** | Legal entities by name or LEI (GLEIF): register data, parents and subsidiaries; public profile from Wikidata (official website, industry, listings) |
| **Threat Intelligence** | Reputation of an IP, domain or file hash in VirusTotal, abuse.ch (URLhaus, ThreatFox, MalwareBazaar), AbuseIPDB, AlienVault OTX, GreyNoise, Shodan InternetDB and the Tor exit list, plus **custom sources**: any HTTPS JSON API you add in Settings |
| **Relationship Graph** | Interactive map of everything found: expand from any node with the modules that fit it, filter, find paths, see why a relationship exists, save views, export PNG, JSON or GraphML, or open it in its own window |
| **Inference engine** | Explainable rules (same organization, domain controlled through its official website or an OV certificate, group assets) with confidence scores, recalculated after every collection |
| **Reports** | PDF, self-contained HTML and versioned JSON: methodology, sources and their reliability, relationships and their basis, your decisions, limitations, TLP marking and an evidence annex with SHA-256 hashes; each export is recorded in the activity log |
| **Dashboard** | Key figures for the active investigation, its composition by category and the status of its evidence |

The interface is available in **English and Spanish**, including the messages the sources produce,
with a **light and a dark theme** (or follow the system). Each information category keeps its own
color across the sidebar, the dashboard and the graph.

<table>
  <tr>
    <td><img src="docs/images/dashboard-dark.png" alt="Dashboard, dark theme"></td>
    <td><img src="docs/images/dashboard-light.png" alt="Dashboard, light theme"></td>
  </tr>
  <tr>
    <td><img src="docs/images/graph-light.png" alt="Relationship graph, light theme"></td>
    <td><img src="docs/images/settings-light.png" alt="Settings: language and theme"></td>
  </tr>
</table>

<sub>Screenshots use sample data with names reserved for documentation (example.com, 192.0.2.0/24).</sub>

## Install

Download the installer for your system from the [latest release](https://github.com/xrt671/gh0st-osint/releases/latest):

| System | File |
|---|---|
| Windows 10/11 | `GH0ST_x.y.z_x64-setup.exe` (recommended, no administrator rights) · `.msi` for managed deployments |
| Linux | `.AppImage` (any distribution) · `.deb` (Debian/Ubuntu) · `.rpm` (Fedora/openSUSE) |
| Arch Linux | `PKGBUILD` attached to each release (builds from source) |

Verify downloads with `SHA256SUMS.txt`. GH0ST checks for signed updates at startup (you can turn
this off in **Settings → Updates**) and only installs one after you confirm.

## Getting started

1. **Create an investigation** (**New Investigation**): give it a name, an objective and an OPSEC
   profile. Standard suits most work; choose Strict when the target must not see any lookup.
2. **Collect.** Open a module from the sidebar, such as Domain Intelligence, and enter a target.
   Each step shows its source and, if something fails or is skipped, why.
3. **Explore** the results in the **Relationship Graph**. Select any entity to see where it came
   from, or expand it with the modules that apply to it.
4. **Review** inferred relationships: verify, dispute or refute them; your decisions are recorded.
5. **Report**: export a PDF, HTML or JSON report with its evidence annex.

Optional: add API keys in **Settings → API keys**, set a proxy in **Settings → Network**, and
download the offline geolocation database in **Settings → Geolocation**.

## Sources and API keys

Most sources work without any account.

| Access | Sources |
|---|---|
| **No key** | DNS over HTTPS (Cloudflare, Quad9 or Google), RDAP and WHOIS, Certificate Transparency (CertSpotter, crt.sh), RIR RDAP, Team Cymru, RIPEstat, GLEIF, Wikidata, AlienVault OTX, GreyNoise Community, Shodan InternetDB, Tor exit list, Pwned Passwords, DB-IP Lite geolocation (downloaded once, queried offline) |
| **Free key** | VirusTotal, abuse.ch, AbuseIPDB |
| **Paid key** | Have I Been Pwned (breach exposure of an email address) |

Some free plans allow non-commercial use only. Limits, reliability grades and what is kept from
each source are listed in [docs/sources](docs/sources/README.md).

## Privacy and responsible use

GH0ST only contacts the sources you run, GitHub (to check for updates, if enabled) and DB-IP (if
you download the geolocation database). It sends a generic User-Agent, never your details.

GH0ST is meant for lawful research, security assessments of assets you are authorized to assess,
threat intelligence and journalism. It uses public sources and official APIs only: no intrusive
scanning, no access to accounts, no collection of credentials. You are responsible for using it in
line with the law that applies to you (for example, the GDPR when processing personal data) and
with each source's terms of service.

## Keyboard shortcuts

| Shortcut | Action |
|---|---|
| Ctrl+K | Command palette |
| Ctrl+B | Show or hide the sidebar |
| Ctrl+I | Show or hide the inspector |

## Documentation

- [Architecture](docs/architecture.md) and [decision records](docs/adr/)
- [Data model](docs/data-model.md)
- [Modules](docs/modules/) and [sources](docs/sources/README.md)
- [Threat model](docs/security/threat-model.md)
- [Building from source](docs/development.md), [testing](docs/testing.md) and [distribution](docs/distribution.md)

## Status

GH0ST is in its 0.1 series: the features above work and are tested, and the file format is
versioned with migrations, but expect changes between releases. Bug reports and ideas are welcome
in [Issues](https://github.com/xrt671/gh0st-osint/issues).

## License

[Apache 2.0](LICENSE). Third-party components and their licenses are listed in
`THIRD-PARTY-NOTICES.txt`, which ships with every package.
