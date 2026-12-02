# Data model

The actual schema lives in `crates/ghost-store/migrations/`. This document explains the why.

## Files

| File | Contents | `application_id` |
|---|---|---|
| `<data>/catalog.db` | Investigation index (cache) and application audit | `GHSC` |
| `<data>/investigations/<id>.gh0st` | A complete, self-contained investigation | `GHST` |

`<data>` is the application data directory (`%APPDATA%\app.ghostosint.desktop` on Windows,
`~/.local/share/app.ghostosint.desktop` on Linux).

- `.gh0st` extension since the project was renamed (GHOST → GH0ST). Older investigations keep
  their `.ghost` file (the catalog stores each file name) and import accepts both extensions. The
  application identifier (`app.ghostosint.desktop`), which determines the data directory, did not
  change so that no data is lost.
- The **`.gh0st` file is the source of truth**. The catalog copies the name, target, OPSEC profile
  and dates to list investigations without opening each file, and is corrected when the
  investigation is opened if it differs.
- The `application_id` makes it possible to reject on import any file that is not a GH0ST
  investigation, even if it is a valid SQLite database.
- `user_version` stores the schema version. A file from a newer version of GH0ST is rejected
  (`newer_schema`); an older one is migrated when opened.
- Every table is `STRICT`: SQLite rejects values of the wrong type.
- WAL mode; copies (export, duplicate, import) are made with `VACUUM INTO`, which produces a
  consistent, compacted file even with pending changes in the WAL.

## Investigation

| Table | Purpose |
|---|---|
| `investigation_meta` | A single row: id (UUIDv7), name, target, description, OPSEC profile, dates, GH0ST version that created it |
| `note` | Investigator notes on the investigation or, later on, on entities, relationships or observations |
| `activity_log` | Append-only, hash-chained activity log |

### Activity log

Each entry stores `prev_hash` and
`hash = SHA-256(prev_hash ␟ seq ␟ ts ␟ actor ␟ action ␟ target_kind ␟ target_id ␟ details)`.

- SQL triggers prevent `UPDATE` and `DELETE` from GH0ST.
- Verification walks the chain and detects modified (`hash_mismatch`), deleted (`missing_entry`)
  or relinked (`broken_link`) entries, even if someone edits the file with another tool.
- It is not a signature: whoever has the file can rewrite the whole chain. It detects partial
  tampering and errors; signing with the investigator's key is left for a future version.
- Export and import are recorded in the log itself; the exported copy contains its own export
  entry. Deleting an investigation is recorded in the catalog's `audit_event`, because the file
  no longer exists.

## Provenance

The tables exist since schema v1. Schema v2 adds
`observation.source_id` (the specific source of each observation), `observation.qualifiers` (data
about the fact: MX priority, TTL, certificate dates) and `source.independence_group`. Schema v3
removes the closed list of kinds from `entity.kind` (rebuilding the table with foreign keys
disabled and verified afterwards): a new entity kind needs no migration.

```
source ──┐
         ▼
collection_run ──▶ raw_artifact ──▶ observation ──▶ relationship_support ──▶ relationship
                                        │                                       ▲
                                        ▼                                       │
                                      entity ───────────────────────────────────┘
```

| Table | Purpose | Key rules |
|---|---|---|
| `source` | Source queried | `class` = OPSEC class; `reliability` = Admiralty scale A–F |
| `collection_run` | A module run | `status` includes `partial`; `error_detail` keeps the source error |
| `raw_artifact` | Original compressed response with its SHA-256 | Immutable (triggers) |
| `entity` | Canonical entity | Unique per `(kind, canonical_value)`; `kind` open since v3 (only `[a-z_]`, 1–32) |
| `observation` | Subject–predicate–object statement | Immutable; object = entity **or** literal; `credibility` 1–6 |
| `relationship` | Graph edge | `status` ∈ observed, corroborated, analyst_verified, inferred, disputed, refuted; `confidence` ∈ [0, 1]; an inference requires a `rule_id` |
| `relationship_support` | What supports a relationship | An observation **or** a premise relationship; for an inference, the union of the premises of its derivations |
| `inference_derivation` | How an inferred relationship was derived (v4) | Rule, confidence and date; several per relationship |
| `inference_premise` | Premises of a derivation (v4) | A relationship **or** an observation, in order |
| `graph_view` | Saved map view (v5) | Unique name; state = JSON object (filters, positions, camera) |

v6 adds non-partial indexes on `relationship_support` to query the support of a
relationship.

The constraints are tested in `crates/ghost-store/src/workspace.rs`
(`provenance_constraints_are_enforced`).

### Facts versus inferences

- An `observed` or `corroborated` relationship always has observations supporting it.
- An `inferred` relationship always has a rule and derivations with their premises (relationships
  or observations). It never becomes `analyst_verified` on its own: that requires an explicit
  analyst action, recorded in the log. See [`docs/modules/inference.md`](modules/inference.md).

### Canonical forms

| Kind | Canonical form | Example |
|---|---|---|
| `domain` | ASCII (punycode), lowercase, no trailing dot | `xn--bcher-kva.example` |
| `ip` | Rust `IpAddr` (compressed IPv6, RFC 5952) | `2001:db8::1` |
| `netblock` | CIDR with host bits set to zero | `8.8.8.0/24` |
| `asn` | `AS` + number (reserved and private ones are rejected) | `AS15169` |
| `certificate` | SHA-256 of the DER in lowercase hex (`:` and uppercase accepted) | `56986996…0c5220` |
| `organization` | Normalized whitespace, lowercase | `google llc` |
| `email` | Lowercase local part (dot-atom, no quotes) + canonical domain | `ana+news@example.com` |
| `breach` | Have I Been Pwned `Name` in lowercase | `adobe` |
| `document` | SHA-256 of the file contents in lowercase hex | `ba7816bf…f20015ad` |

### Entity confidence

An entity does not store its own confidence: it is computed when the graph is read, with the same
rule as relationships (best observation per independence group, combined with noisy-OR), over the
observations that mention it as subject or object. An entity introduced only by the analyst (the
input of a run without observations) has no computed confidence (`null`).

## Catalog

| Table | Purpose |
|---|---|
| `investigation` | Metadata cache and file name of each investigation; last opened date |
| `audit_event` | Operations that cannot be stored in the investigation (deletion) |
| `setting` | Application settings (network: DoH resolver, proxy) — v2 |

Interface preferences (language, panels, update check) are not investigation data: they are stored
in the WebView's local storage.
