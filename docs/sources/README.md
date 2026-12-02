# Sources

Each source has a stable identifier (`source.id`), an OPSEC class, a reliability rating (Admiralty
scale) and an independence group. The adapters live in `crates/ghost-sources`.

Every request goes out through `ghost-net`: mandatory HTTPS, generic User-Agent
(`GH0ST/<version> (OSINT research tool)`, no investigator data), size limit, retries on
429/5xx/timeouts and a minimum interval between requests to the same source.

| id | Source | Class | Rel. | Group | Limits and conditions |
|---|---|---|---|---|---|
| `dns` | DNS over HTTPS (Cloudflare, Quad9 or Google; configurable) | target_indirect | B | dns | Public use of the resolvers. 6 queries per domain in Domain Intelligence; in Email Intelligence 6–7 for the mail configuration and ~30 for DKIM (one per selector in `assets/data/dkim-selectors.txt`). The target's authoritative server may see queries coming from the resolver. |
| `rdap` | RDAP of the TLD registry, located through <https://data.iana.org/rdap/dns.json> | third_party_passive | A | registry | Public registry services; some rate-limit. Minimum interval 0.5 s. |
| `whois` | WHOIS (RFC 3912) via whois.iana.org → TLD server | third_party_passive | C | registry | Free text (credibility 3). Some registries require prior authorization or limit per IP. Minimum interval 2 s. Not available with a proxy. |
| `crtsh` | <https://crt.sh> (Sectigo) | third_party_passive | B | ct | Free service with no guarantees; slow responses and frequent 502 errors. 90 s timeout, minimum interval 5 s, maximum 64 MB. As the Certificate Intelligence fallback it downloads the 25 most recent certificates (`?d=<id>`, 1 s between downloads). |
| `certspotter` | <https://api.certspotter.com> (SSLMate) | third_party_passive | B | ct | Without a key there is a small hourly quota (100 queries/hour) and only current certificates are listed; at most 10 pages are used. Certificate Intelligence also requests each certificate's DER (`expand=cert_der`). |
| `rdap_ip` | RIR RDAP (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC), located through <https://data.iana.org/rdap/ipv4.json> and `ipv6.json` | third_party_passive | A | rir | Public services; the RIR may redirect to another one. Minimum interval 0.5 s. |
| `team_cymru` | Team Cymru IP-to-ASN over DNS (`origin.asn.cymru.com`, `origin6`, `asn.cymru.com`) via DoH | third_party_passive | B | bgp_cymru | Free service; its DNS sometimes returns SERVFAIL (RIPEstat is used then). Neither the target nor Cymru sees the investigator's IP. |
| `ripestat` | <https://stat.ripe.net> (`network-info`, `as-overview`) | third_party_passive | B | bgp_ris | Public API; identifies itself with `sourceapp=gh0st-osint` (generic name, no user data). Minimum interval 0.25 s. |
| `dns_ptr` | Reverse DNS (PTR) via DoH, with forward A/AAAA confirmation | target_indirect | B | dns | The block's authoritative server (the IP holder) may see the resolver's query. At most 5 names per IP. |
| `tls` | Direct TLS handshake with the domain's server (DoH to resolve; rustls, Mozilla roots) | target_direct | A | tls | Direct contact: the server sees the investigator's IP. Active profile only. Handshake only, no HTTP request. Minimum interval 1 s. Not available with a proxy. |
| `email_syntax` | Local analysis of the address (lists in `assets/data`) | local | A | local_email | No network. |
| `gleif` | <https://api.gleif.org/api/v1> (LEI register) | third_party_passive | A | gleif | Free, no key. Public limit of 60 requests/minute: minimum interval 1 s; 4 requests per organization. Candidate searches are not stored. |
| `wikidata` | <https://www.wikidata.org/w/api.php> (search by LEI, `wbgetentities`) | third_party_passive | C | wikidata | Free, no key. Collaborative. Minimum interval 0.5 s; 2–3 requests per organization. |
| `file_metadata` | Local file metadata (`ghost-metadata`) | local | A | local_file | No network. Read-only; size and decompression limits (see `docs/modules/metadata.md`). |
| `hibp` | <https://haveibeenpwned.com/api/v3> (`breachedaccount`) | third_party_passive | B | hibp | Paid API: user's key in the OS keychain, `hibp-api-key` header. 404 = no breaches. Minimum interval 6 s (basic plan: 10/min). Exposure only. |
| `pwnedpasswords` | <https://api.pwnedpasswords.com/range/> | third_party_passive | — | — | Free, no key. k-anonymity with `Add-Padding`. Produces no observations or artifacts: the result is not stored. |
| `virustotal` | <https://www.virustotal.com/api/v3> (`ip_addresses`, `domains`, `files`) | third_party_passive | B | virustotal | User's key in the keychain (`x-apikey`). Free plan: 4 requests/minute (15 s interval), 500/day, non-commercial use. 404 = unknown indicator. Lookup only: files and URLs are never uploaded. |
| `abusech` | URLhaus (`urlhaus-api.abuse.ch/v1/host/`), ThreatFox (`threatfox-api.abuse.ch/api/v1/`), MalwareBazaar (`mb-api.abuse.ch/api/v1/`) | third_party_passive | B | abusech | User's free Auth-Key in the keychain (`Auth-Key` header), the same for all three. 2 requests per indicator, 1 s interval. Samples are never downloaded. |
| `abuseipdb` | <https://api.abuseipdb.com/api/v2/check> | third_party_passive | C | abuseipdb | User's key in the keychain (`Key` header). Free plan: 1,000 queries/day. No `verbose`. IP only. |
| `otx` | <https://otx.alienvault.com/api/v1/indicators> (`general` section) | third_party_passive | C | otx | No key. 1 s interval. Very noisy community pulses (credibility 3). |
| `greynoise` | <https://api.greynoise.io/v3/community> | third_party_passive | B | greynoise | No key, small quota (429 when exhausted). IPv4 only. 404 = not seen scanning. |
| `internetdb` | <https://internetdb.shodan.io> | third_party_passive | B | shodan | No key, non-commercial use; weekly data. 404 = no data. Vulnerabilities inferred from versions (credibility 3). |
| `tor_exit` | <https://check.torproject.org/torbulkexitlist> | third_party_passive | A | tor | No key. The full list is downloaded and compared locally: the Tor Project does not learn which IP is checked. |
| `dbip_lite` | Local DB-IP City Lite database (MMDB) | local | C | geo_dbip | CC BY 4.0 license: attribution "IP Geolocation by DB-IP". Lookups never leave the machine; only the monthly download (`download.db-ip.com`) uses the network. |

## Data minimization

- RDAP and WHOIS: only registrar, dates, statuses and name servers. Contacts are not extracted even
  if the response includes them; the original response is kept as an artifact, unprocessed, for
  traceability.
- CT (subdomains): domain names only; email addresses in certificates are ignored.
- Certificates: technical certificate fields (subject and issuer as DN, validity, key,
  DNS names and IPs in the SAN). Email addresses in the SAN are not extracted. The subject is only
  linked as an organization if the CA verified it (OV/EV).
- IP RDAP: block, name, handle, country, type, dates and the holder organization's name. Never
  contacts (abuse, technical, addresses). If the RIR marks the holder as a person, their name is
  not stored.
- Geolocation: only country, region, city, approximate coordinates and continent.
- Email: from DMARC/TLS-RPT the report destinations are stored as published; no other addresses
  are extracted.
- File metadata: the file's name (never the path), size, type, hashes, metadata fields and the
  original metadata blocks are stored. The file is not copied and its content is not extracted;
  from `word/document.xml` and `content.xml` only the names of revision and comment authors.
- Organizations: from GLEIF, legal-entity data (GLEIF does not register natural persons); from
  Wikidata, organization data only, never founders, executives or individual shareholders.
- Threat intelligence: verdict, counts, dates, malware families, tags and technical data (ports,
  CPE, CVE). From OTX, only each pulse's identifier, dates, TLP and ATT&CK techniques (their texts
  may name people); from AbuseIPDB, only the score and counts (no reports or comments); never who
  reported. Malicious URLs are stored as text and shown defanged.
- HIBP: only the breach name, dates, number of accounts, whether it is verified and the exposed
  data classes. Never passwords, dumps, combolists or pastes.
