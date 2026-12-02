# Email Intelligence module

## What it does

The input is an **email address** or a **domain** (its mail configuration only).

| Step | Source | OPSEC class | With a domain |
|---|---|---|---|
| Address analysis | Local (lists in `assets/data`) | `local` | not applicable |
| Mail configuration | MX, SPF, DMARC, MTA-STS, TLS-RPT, BIMI over DNS over HTTPS | `target_indirect` | yes |
| DKIM | ~30 common selectors (`assets/data/dkim-selectors.txt`) via DoH | `target_indirect` | yes |
| Breaches | Have I Been Pwned, `breachedaccount` (user's key) | `third_party_passive` | not applicable |

The steps run in parallel with the shared lifecycle (`runner.rs`). Without an HIBP key, the breach
step is skipped with reason `api_key_missing` and the UI links to Settings.

Separately, **password checks** with Pwned Passwords (no key): not part of the investigation and
leaves no trace (see below).

## Address analysis

- Normalization: lowercase local part (dot-atom, no quoted parts) and canonical domain (IDNA).
  `Ana@Example.com` and `ana@example.com` are the same entity.
- Subaddress (`ana+news@` → tag `news`), role mailbox (`info@`, `support@`…), free provider
  (gmail.com…) or disposable provider (mailinator.com…), according to editable lists in
  `assets/data`. None of this proves that the address exists or who uses it.

## Mail configuration

- **MX** with the same predicate as Domain Intelligence (`dns.mx` → `has_mx`): they converge.
- **SPF**: record, `all` qualifier, `include:`/`redirect=` (each included domain is an
  `spf_includes` relationship: it often reveals the provider), direct DNS lookups (warning if > 10)
  and multiple records (invalid).
- **DMARC**: `p`, `sp`, `pct`, `adkim`, `aspf`, `rua`, `ruf`. If a subdomain does not publish one,
  the registrable domain's record is queried and marked as inherited.
- **MTA-STS**, **TLS-RPT**, **BIMI**: presence and main tags.
- **Absence** is recorded (`none` with `present: false`) to distinguish "does not have it" from
  "not checked". The most recent data always wins.
- Assessment in the UI (icon + text): SPF `-all` good, `~all`/`?all` weak, `+all` or missing bad;
  DMARC `reject`/`quarantine` good, `none` weak, missing bad.

## DKIM

- Each selector is a query to `<selector>._domainkey.<domain>` that the target's authoritative
  server sees: the step can be turned off.
- For each key: type, approximate size (RSA), revoked (empty `p=`). If the selector is a CNAME to
  a provider (SendGrid, Mailchimp, Microsoft…), a `dkim_delegated_to` relationship is recorded.
- Not finding any selector does **not** prove the domain does not sign: it may use others.

## Breaches (exposure only)

- Official HIBP v3 API with the user's key. The key lives in the **system keychain**
  (`ghost-secrets`: Credential Manager on Windows, Secret Service on Linux) and the interface never
  receives it: only whether it is configured. It never appears in artifacts, logs or errors.
- For each breach: `breach` entity (HIBP `Name` key), `exposed_in` relationship from the address,
  `breach_of` to the service's domain, date, date added to HIBP, affected accounts, whether it is
  verified and the exposed data classes. `breach.count` also records a result of 0 (checked, no
  breaches).
- Dumps, combolists or pastes are **never** downloaded, queried or indexed, and passwords are
  never obtained. Sensitive breaches are not returned by this API.

## Pwned Passwords

- The SHA-1 is computed locally and only its **first 5 characters** are sent
  (`/range/<prefix>`, k-anonymity) with `Add-Padding: true`; the comparison is local.
- The result (times seen) is shown and discarded: it is not stored in the investigation, the
  activity log or the application log. The field is cleared on submit.

## Entities and relationships

| Predicate | Subject → object | Relationship |
|---|---|---|
| `email.domain` | address → domain | `at_domain` |
| `email.local_part`, `email.tag`, `email.category` | address → literal | — |
| `mail.spf`, `mail.dmarc`, `mail.mta_sts`, `mail.tls_rpt`, `mail.bimi`, `mail.dkim` | domain → literal | — |
| `mail.spf_include` | domain → included domain | `spf_includes` |
| `mail.dkim_delegated` | domain → provider domain | `dkim_delegated_to` |
| `breach.exposed_in` | address → breach | `exposed_in` |
| `breach.domain` | breach → domain | `breach_of` |
| `breach.count` | address → literal | — |
| `breach.date`, `breach.added`, `breach.pwn_count`, `breach.verified`, `breach.data_class` | breach → literal | — |

New entities: `email` and `breach`. No schema change (kinds are open since v3).

## Known limitations

- HIBP is paid; without a key there is only local analysis and DNS.
- HIBP domain search (`breacheddomain`, only for domains the user has verified in HIBP) is not
  implemented.
- The provider and selector lists are short and editable, not exhaustive.
