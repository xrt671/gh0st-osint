# Domain Intelligence module

## What it does

Given a domain (or a URL, from which the host is extracted), within the active investigation:

| Step | Primary source | Fallback | OPSEC class |
|---|---|---|---|
| DNS | DNS over HTTPS (A, AAAA, CNAME, MX, NS, TXT) | — | `target_indirect` |
| Registration | RDAP (IANA bootstrap) | WHOIS (TCP/43) | `third_party_passive` |
| Certificate Transparency | crt.sh | CertSpotter | `third_party_passive` |

The three steps run in parallel. Each step:

1. Is skipped if the investigation's OPSEC profile does not allow its class (*Strict* profile → no
   DNS). The skip is recorded.
2. Queries its source; if it fails, tries the fallback and says so.
3. Stores in one transaction the original response (compressed artifact with its SHA-256), the
   observations, the entities (deduplicated) and the relationships.
4. Reports the result: observations, new entities, **warnings** (incomplete result) and **notes**
   (information that does not affect completeness).

The whole run is recorded in `collection_run` and in the activity log with its status: `ok`,
`partial` (a step failed or had warnings), `error` or `cancelled`.

## Normalization

- Domains: lowercase, no trailing dot, IDNA → punycode, valid labels (`_` allowed), IPs and public
  suffixes (`co.uk`) rejected according to the Public Suffix List.
- Registration data is requested for the registrable domain (`www.bbc.co.uk` → `bbc.co.uk`).
- CT: the `*.` wildcard is removed (recorded as a transformation) and values that are not domain
  names (email addresses in the SAN) are ignored.

## Facts versus inferences

Every relationship from this module is **observed**. A relationship becomes **corroborated** when
it is asserted by sources from **different independence groups**:

- DNS (`dns`) and RDAP/WHOIS (`registry`) corroborate the name servers (`has_ns`).
- crt.sh and CertSpotter share a group (`ct`): they index the same logs and do not corroborate
  each other.
- RDAP and WHOIS share a group (`registry`).

Confidence: source reliability (Admiralty A–F) × credibility (1–6); independent sources are
combined with noisy-OR.

## What this module does NOT claim

- A subdomain seen in CT does not mean it exists in DNS today: only that a certificate was issued.
- A DNS record "not seen in the last query" may have changed or be a different resolver answer
  (load balancing, geolocation).
- Registration contact data (registrant, administrative, technical) is not collected.

## Known limitations

- Technology detection (requires direct contact with the target): not implemented; it will be
  added as a `target_direct` step, disabled by default.
- WHOIS does not work with a proxy (it is refused rather than going out without it) and some
  registries restrict access by IP (e.g. `.es`).
- crt.sh rate-limits and fails often; CertSpotter without a key has an hourly quota and at most 10
  pages are queried.
- At most 10,000 subdomains per query (a warning is shown if exceeded).
- A run interrupted because the application closed is closed as cancelled the next time the
  investigation is opened.
