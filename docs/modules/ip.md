# IP Intelligence module

## What it does

Given a **public** IP address (IPv4 or IPv6), within the active investigation:

| Step | Primary source | Fallback | OPSEC class |
|---|---|---|---|
| Registration | RIR RDAP (IANA bootstrap `ipv4.json`/`ipv6.json`) | — | `third_party_passive` |
| Autonomous system | Team Cymru IP-to-ASN (TXT over DNS over HTTPS) | RIPEstat | `third_party_passive` |
| Reverse DNS | PTR over DNS over HTTPS + forward confirmation (FCrDNS) | — | `target_indirect` |
| Geolocation | Local DB-IP City Lite database (MMDB) | — | `local` |

The four steps run in parallel with the same lifecycle as Domain Intelligence
(`crates/ghost-engine/src/runner.rs`): OPSEC profile per step, fallback if the primary fails,
transactional storage with the original artifact, warnings and notes, cancellation.

- Private, loopback, link-local, multicast, documentation or reserved addresses are rejected
  **before** touching the network (`ghost-core/src/ip.rs`).
- The page lists the IPs already known in the investigation (e.g. those from the A/AAAA records of
  investigated domains) and lets you investigate them one by one or in a batch ("pending"). Non-
  public ones are shown but not investigated.

## Entities and relationships

| Predicate | Subject → object | Relationship | Source |
|---|---|---|---|
| `rir.netblock` | IP → block | `in_netblock` | RDAP |
| `rir.allocated_to` | block → organization | `allocated_to` | RDAP |
| `rir.name`, `rir.handle`, `rir.country`, `rir.allocation`, `rir.range`, `rir.registered`, `rir.updated` | block → literal | — | RDAP |
| `bgp.prefix` | IP → prefix | `in_netblock` | Cymru / RIPEstat |
| `bgp.origin` | IP → AS | `announced_by` | Cymru / RIPEstat |
| `bgp.announced_by` | prefix → AS | `announced_by` | Cymru / RIPEstat |
| `asn.holder` | AS → organization | `operated_by` | Cymru / RIPEstat (credibility 3: derived from the AS name) |
| `asn.name`, `asn.country`, `asn.registry`, `asn.allocated` | AS → literal | — | Cymru / RIPEstat |
| `dns.ptr` | IP → domain | `ptr_to` | Reverse DNS |
| `dns.a` / `dns.aaaa` | domain → IP | `resolves_to` | Reverse DNS (only if FCrDNS confirms) |
| `geo.country`, `geo.region`, `geo.city`, `geo.coordinates`, `geo.continent` | IP → literal | — | DB-IP Lite |

Every predicate is declared in the module itself (`Predicate::new`), without touching the core.
The new entities are `asn` (`AS15169`) and `netblock` (CIDR with host bits set to zero,
`8.8.8.0/24`).

**Relationship with domains**: no dedicated step is needed. The IP a domain resolved to and the
investigated IP are the same entity (`ip:8.8.8.8`), so the graph links them; the IP view shows the
domains that resolve to it.

**Corroboration**: if the RIR block and the BGP prefix match (`8.8.8.0/24` in both), the
`in_netblock` relationship is corroborated (groups `rir` and `bgp_*`). The block's holder
organization (RDAP) and the AS's (Cymru) are deduplicated if they have the same normalized name.

## Offline geolocation

- **DB-IP City Lite** database (CC BY 4.0), in `<data>/geo/`. Downloaded from Settings
  (`download.db-ip.com`, monthly release; if this month's does not exist yet, the previous one)
  through the network settings, or a `.mmdb` imported by hand.
- The download is decompressed in streaming with limits (300 MB compressed, 1 GB decompressed),
  validated by opening it, and only then replaces the previous one.
- It is loaded into memory on first use (no `mmap`, which requires `unsafe`; this also avoids
  locking the file on Windows). The City edition takes about 125 MB.
- Mandatory attribution: "IP Geolocation by DB-IP" (<https://db-ip.com>), visible in Settings and
  next to each result.
- Reliability C and credibility 3: the location is approximate and is usually that of the
  provider or its point of presence. Replaceable by another compatible MMDB database (GeoLite2) if
  decided.

## What this module does NOT claim

- Geolocation does not locate people.
- A PTR without forward confirmation (FCrDNS) does not prove the name belongs to whoever uses the
  IP: it is stored with credibility 3 and a note.
- The organization name derived from the AS name is an approximation.
- RIR contacts (abuse, technical, addresses) are not collected. If the RIR marks the holder as a
  person (`kind: individual`), their name is not stored.

## Known limitations

- Team Cymru's DNS sometimes fails (SERVFAIL); RIPEstat is used then.
- No fallback for IP RDAP (each RIR's WHOIS has a different format).
- Batch investigation uses the same steps for every IP and does not retry failed ones.
