# Threat Intelligence module

## What it does

Looks up the reputation of an **indicator** in authoritative sources and stores what each one
says, with its provenance, without mixing them.

Supported indicators:

- **Public IP**. Private and reserved ones are rejected before touching the network.
- **Domain**. A URL is reduced to its domain.
- **File hash**: MD5, SHA-1 or SHA-256, with or without an `md5:` prefix.
  - A SHA-256 is the `document` entity, the same one Metadata Intelligence creates.
  - An MD5 or SHA-1 matching a file already analyzed in the investigation resolves to that file.
  - If it matches none, it is an `indicator` entity (`md5:<hex>`, `sha1:<hex>`). The `hash_of`
    relationship links it to the file when a source provides its SHA-256.

| Step | Source | IP | Domain | Hash | Key | Rel. |
|---|---|---|---|---|---|---|
| VirusTotal | API v3 | ✓ | ✓ | ✓ | yes (free) | B |
| abuse.ch | URLhaus `host`, ThreatFox `search_ioc`/`search_hash`, MalwareBazaar `get_info` | ✓ | ✓ | ✓ | yes (free Auth-Key) | B |
| AbuseIPDB | API v2 `check` (90 days, no `verbose`) | ✓ | — | — | yes (free) | C |
| AlienVault OTX | `indicators/*/general` | ✓ | ✓ | ✓ | no | C |
| GreyNoise | Community API | IPv4 | — | — | no | B |
| Shodan InternetDB | `internetdb.shodan.io` | ✓ | — | — | no | B |
| Tor | `torbulkexitlist`, local comparison | ✓ | — | — | no | A |

- All of them are `third_party_passive`: the target does not see the queries and no OPSEC profile
  blocks them. The source does learn which indicator was queried.
- The steps run in parallel with the shared lifecycle.
- A source that does not support the indicator type is skipped as "not applicable" and does not
  count toward the run status.
- Keys are stored in the system keychain (`ghost-secrets`) and configured in Settings. In the
  interface, a source without a key appears disabled, with a link to Settings.
- Files and URLs are **never** uploaded (which would make them public on VirusTotal), and malware
  samples are never downloaded.

## Custom sources

Besides the built-in sources, the analyst can add **any HTTPS API that returns JSON** in
**Settings → Custom sources** and query it from this module like any other source.

| Setting | Detail |
|---|---|
| Name | Shown in the source list, provenance and reports |
| API URL | `https://…` with `{indicator}` where the IP, domain or hash goes, and optionally `{kind}` (`ip`, `domain`, `hash`). The host cannot depend on the indicator |
| Supported indicators | IP, domain and/or hash; the source is skipped for the others |
| API key | None, in a header (`x-apikey: …`), `Authorization: Bearer …` or in a URL parameter |
| Reliability | Admiralty A–F, as assessed by the analyst (default F, "cannot be judged") |
| Extracted fields | Optional label + JSON Pointer pairs (`/data/attributes/reputation`), at most 20 |

How it behaves:

- Only `GET` over HTTPS, through the configured proxy, with a 30 s timeout, at most 5 MB per
  response and at least 1 s between requests to the same source.
- The key is stored in the system keychain (`custom_source_<id>`), never in the database, and the
  interface never receives it. A key sent as a URL parameter is replaced with `***` in the stored
  request summary. Deleting a source also deletes its key.
- The **full response** is stored as an artifact. Only the defined fields are extracted, as
  `threat.custom.<id>` facts (`label: value`, with the label, pointer and value as qualifiers);
  arrays give one fact per element (at most 20). `threat.custom.<id>.response` records whether the
  source returned data (`found`) or a 404 (`not_found`).
- Extracted values have credibility 6 ("cannot be judged"): GH0ST does not interpret them, and
  custom sources **produce no verdict**.
- All custom sources run in a single "Custom sources" step. A failing source (missing key, HTTP
  error, non-JSON response) is reported as a warning and does not stop the others.
- They are classed as `third_party_passive`. The source learns every indicator queried: only use
  services you trust and whose terms allow this use.
- Graph expansion does not query custom sources; they are chosen by hand in this module.
- Definitions (without keys) are stored in the catalog, shared by all investigations; at most 50.

## Verdict per source

Besides its data, each source produces a normalized verdict (`threat.verdict`) with its reason:

| Verdict | Meaning |
|---|---|
| `malicious` | The source identifies it as malicious |
| `suspicious` | There are signs |
| `low` | Isolated or low-confidence reports |
| `benign` | The source identifies it as legitimate: known service or allow list |
| `no_reports` | The source has no reports. **It does not mean it is safe** |

Criteria:

- **VirusTotal**: 3 or more engines → malicious; 1–2, or any "suspicious" → suspicious.
- **AbuseIPDB**:
  - score ≥ 75 → malicious;
  - ≥ 25 → suspicious;
  - reports below 25 → minor signs;
  - on the allow list → legitimate.
- **abuse.ch**: the services are combined and the most severe wins.
  - URLhaus: active URLs or the host on a blocklist → malicious; only inactive URLs → suspicious.
  - ThreatFox: confidence ≥ 50 → malicious.
  - MalwareBazaar: known sample → malicious.
- **OTX**:
  - validated as legitimate (allow list, known false positive) → legitimate;
  - 3 or more pulses → suspicious;
  - 1–2 pulses → minor signs.
- **GreyNoise**:
  - malicious classification → malicious;
  - known service (RIOT) or benign scanner → legitimate;
  - scanning for an unknown purpose → minor signs.
- **InternetDB**: only gives a verdict if Shodan tags the IP as `compromised`, `c2`, `malware` or
  `doublepulsar` (→ suspicious).
- **Tor**: gives no verdict. Being an exit node is a fact, not an accusation.

The interface shows the most recent verdict from each source and the most severe of all, without
computing a combined score: each source uses its own criteria.

## Entities and relationships

| Predicate | Subject → object | Relationship |
|---|---|---|
| `threat.verdict`, `threat.tag` | indicator → literal | — |
| `threat.malware` | indicator → malware family (`malware` entity) | `associated_with` |
| `threat.sha256` | MD5/SHA-1 → file (`document`) | `hash_of` |
| `threat.vt.*` (`detections`, `reputation`, `label`, `file_type`, `file_name`, `first_submission`, `category`) | indicator → literal | — |
| `threat.abuseipdb.score`, `threat.abuseipdb.usage` | IP → literal | — |
| `threat.urlhaus.urls`, `threat.urlhaus.url`, `threat.urlhaus.blocklist`, `threat.threatfox.ioc`, `threat.bazaar.sample` | indicator → literal | — |
| `threat.otx.pulses`, `threat.otx.pulse`, `threat.otx.validation` | indicator → literal | — |
| `threat.greynoise.classification`, `threat.greynoise.noise`, `threat.greynoise.service` | IP → literal | — |
| `threat.shodan.port`, `threat.shodan.tag`, `threat.shodan.cpe`, `threat.shodan.vuln`, `threat.shodan.hostname` | IP → literal | — |
| `threat.tor.exit_node` | IP → literal | — |

- The `malware` entity is normalized by removing spaces, hyphens and capitals, so that
  "Cobalt Strike", "CobaltStrike" and "cobalt_strike" converge. This way, different indicators of
  the same family end up related in the graph.
- Only ThreatFox, MalwareBazaar (credibility "probably true") and VirusTotal's popular
  classification (credibility "possibly true") create families. **OTX does not create families**
  (see below).

## Minimization and security

- **OTX**: pulses are published by any user. Their texts (names, descriptions, tags, families,
  adversaries) sometimes name or accuse specific people. Only each pulse's identifier, dates, TLP
  and ATT&CK techniques are stored; the rest remains in the original response (artifact).
- **AbuseIPDB**: individual reports, which carry free-text comments and who reported, are not
  requested. Nor are the ISP or host names stored: IP Intelligence provides them from
  authoritative sources.
- **abuse.ch**: reporter names are not stored.
- **Malicious URLs**: stored as text and shown defanged in the interface
  (`hxxp://evil[.]example`), never as a link.
- **Shodan**: vulnerabilities are inferred from the software version, unverified (credibility
  "possibly true"). The interface says so.
- **Keys**: read from the keychain right before the task and sent only in headers. They never
  appear in the artifact (`request_summary` only carries the URL or the body), the logs or the
  interface.

## Known limitations

- Full URLs are not queried, only their domain.
- GreyNoise Community without a key has a small weekly quota; when exhausted, the step fails with a
  clear message (HTTP 429).
- Free VirusTotal: 4 queries per minute (spaced 15 s apart) and non-commercial use. The same
  applies to Shodan InternetDB.
- OTX is very noisy: even legitimate domains (`example.com`) and test files (EICAR) appear in
  pulses. Its allow-list validation partly compensates.
- No MISP or own STIX/TAXII feeds: they can be added as sources.
