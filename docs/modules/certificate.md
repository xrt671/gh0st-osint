# Certificate Intelligence module

## What it does

Given a domain, within the active investigation:

| Step | Primary source | Fallback | OPSEC class |
|---|---|---|---|
| Certificate Transparency | CertSpotter (`/v1/issuances` with `expand=cert_der`) | crt.sh (listing + download of the most recent DERs) | `third_party_passive` |
| TLS handshake | Direct connection to the server (DoH to resolve, rustls) | — | `target_direct` |

The two steps run in parallel with the shared lifecycle (`crates/ghost-engine/src/runner.rs`).

- **CT inventory**: every **current** certificate issued for the domain (optionally also for its
  subdomains; wildcards that cover it are always included). Each certificate is downloaded in full
  (DER) and parsed locally (`ghost-sources/src/x509.rs`), so the data comes from the certificate
  signed by the CA, not from the search engine's summary. The DER is checked against the
  fingerprint CertSpotter reports.
- **TLS handshake**: only with the **active** OPSEC profile (direct contact). The name is resolved
  over DNS over HTTPS, the first address is contacted with SNI = domain, TLS is negotiated and the
  connection is closed **without sending any HTTP request**. The presented chain (PEM), protocol,
  cipher and whether the chain is trusted are stored.
- Trust is evaluated against the Mozilla CA program roots bundled in the binary
  (`webpki-root-certs`): the result is the same on any machine and causes no OCSP/CRL queries to
  third parties. If it is not trusted, the reason is recorded (`expired`, `name_mismatch`,
  `unknown_issuer`…). Handshake signatures are verified (they prove the server holds the
  certificate's key).
- With a proxy configured, the handshake is **refused** (it cannot go through the HTTP proxy)
  rather than going out directly, as with WHOIS.

## Entities and relationships

New entity: `certificate`, identified by the **SHA-256 fingerprint of the DER** (64 lowercase hex
characters). It is the same whether it comes from CertSpotter, crt.sh or the server: that is why
the served certificate and the CT one converge into a single node, and the view shows whether the
server presents a certificate that is not in the logs queried.

| Predicate | Subject → object | Relationship | Source |
|---|---|---|---|
| `cert.san` | certificate → domain / IP | `covers` | CT, TLS |
| `cert.san_wildcard` | certificate → base domain of `*.domain` | `covers_wildcard` | CT, TLS |
| `cert.san_ip` | certificate → IP | `covers` | CT, TLS |
| `cert.issuer_org` | certificate → organization (issuer O, or CN) | `issued_by` | CT, TLS |
| `cert.subject_org` | certificate → subject organization (OV/EV/IV or CA only) | `issued_to` | CT, TLS |
| `cert.subject`, `cert.issuer`, `cert.serial`, `cert.not_before`, `cert.not_after`, `cert.public_key`, `cert.signature_algorithm`, `cert.validation`, `cert.kind`, `cert.sha1` | certificate → literal | — | CT, TLS |
| `cert.revoked` | certificate → `true`/`false` | — | CertSpotter (credibility 2: asserted by the monitor) |
| `tls.certificate` | domain → leaf certificate | `serves_certificate` | TLS |
| `cert.signed_by` | certificate → next in the chain | `signed_by` | TLS (only pairs that chain) |
| `tls.protocol`, `tls.cipher`, `tls.verification` | domain → literal | — | TLS |

- Certificate fields are recorded with credibility 1 (confirmed): they are signed by the CA.
  Reliability B for the CT search engines (group `ct`, they do not corroborate each other) and A
  for the handshake (group `tls`, direct observation). A name seen in CT and in the served
  certificate is corroborated.
- `cert.validation` comes from the CA/Browser Forum policies (`2.23.140.1.2.1` DV, `.2.2` OV,
  `.2.3` IV, `2.23.140.1.1` EV). The subject (`issued_to`) is only linked if the CA verified it.
- In the graph, organizations that issue any certificate have the `certificate_authority` role.

## View

`get_certificate_view(domain)` gathers:

- Certificates covering the domain or a subdomain (also through a one-level wildcard), with their
  status (current, expires in ≤ 30 days, expired, not yet valid, revoked: icon + text), issuer,
  verified subject, validation, key, names, fingerprints and sources. "Only those covering the
  domain" filter.
- Server: verification, IP and port, protocol, cipher and presented chain (following `signed_by`),
  with a warning if the leaf is not in CT.
- **Related domains**: names from other registrable domains appearing in the same certificates
  (pivot: same subject or shared provider).
- History of the module's runs.

## What this module does NOT claim

- That a certificate exists does not mean it is in use today or that the name resolves.
- `cert.revoked` is what the CT monitor knows; no OCSP/CRL queries are made.
- TLS verification is against the Mozilla roots, not the system store.
- No HTTP request is sent and no technologies are detected.

## Known limitations

- CertSpotter without a key only lists current certificates and has a small hourly quota (max. 10
  pages per query; max. 2,000 certificates and 500 names per certificate).
- crt.sh does not return the certificate in its listing: as a fallback only the 25 most recent are
  downloaded, one at a time; it is slow and some downloads usually fail (a warning is shown).
- The handshake uses the first resolved address (A, otherwise AAAA) and TLS 1.2/1.3; servers that
  only speak TLS 1.0/1.1 fail the handshake.
