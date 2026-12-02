# Inference engine

Code: `crates/ghost-store/src/inference.rs`.

## What it does

Derives relationships that no source asserts directly, from what has already been collected, with
**deterministic**, explainable **rules**:

- Each inference is stored with status `inferred`, the rule identifier (`rule_id`) and its
  **derivations**. Each derivation records the rule, its confidence and its premises
  (relationships or observations).
- **Confidence of a derivation** = rule weight × confidence of the weakest premise.
  - A premise verified by the analyst counts as 1.
  - The relationship takes the confidence of its best derivation. They are not combined with
    noisy-OR, because several derivations may share premises.
- **An inference never becomes verified on its own.** Only the analyst changes its status.
- No machine learning, no external sources, no network: everything is local to the investigation.

## Rules

| Rule | Produces | Weight | Premises |
|---|---|---|---|
| `org.alias_name` — Other registered name | `same_as` (org ↔ org) | 0.85 | A's `org.other_name` (GLEIF) matches B's name |
| `org.similar_name` — Equivalent name | `same_as` (org ↔ org) | 0.60 | Same normalized name and same legal form (or one without a form); strongest observation of each |
| `org.shared_name` — Same name, different company | `shares_name_with` (org ↔ org) | 0.60 | Same normalized name with different legal forms or LEIs |
| `domain.official_website` — Official website | `controlled_by` (domain → org) | 0.90 | `official_website` (Wikidata) |
| `domain.certificate_subject` — Certificate in its name | `controlled_by` (domain → org) | 0.75 | `covers`/`covers_wildcard` + `issued_to` of the same certificate |
| `domain.group_asset` — Group asset | `group_asset_of` (domain → parent) | 0.85 | `controlled_by` (inferred) + `subsidiary_of`/`ultimately_controlled_by` |

Details:

- **Normalized name**: lowercased, with accents, punctuation, a leading "the" and trailing legal
  forms removed (S.A., SAU, S.L., Inc, LLC, Ltd, GmbH, AG, plc, B.V., S.p.A., S.A. de C.V.…). So
  "Telefónica, S.A." and "TELEFONICA SA" both become `telefonica`.
  - Names left with fewer than 3 characters are not compared.
  - Nor are groups of more than 10 organizations with the same name (generic names).
- **Same organization or just the same name**: with different legal forms ("Cloudflare, Inc.",
  "Cloudflare Limited", "Cloudflare Pte. Ltd.") or different LEIs they are different companies
  sharing a name, usually from the same group in several countries. They are linked with
  `shares_name_with`, never `same_as`. Equivalent forms are normalized: S.A.U. = S.A.,
  Limited = Ltd, Incorporated = Inc. A name without a legal form ("Telefónica", as Wikidata gives
  it) is compatible with any.
- `org.alias_name` does not apply either if the two organizations have different LEIs.
- **Control is expressed over the registrable domain**. `www.telefonica.com` or a SAN
  `mail.example.com` conclude about `telefonica.com` or `example.com` (Public Suffix List), if that
  domain is already an entity in the investigation. If not, they conclude about the domain itself.
  This avoids one edge per subdomain.
- **Shared certificates**: certificates covering more than 20 registrable domains (CDN, shared
  hosting) are ignored. Their organization does not control everything they cover.
- **Layers**:
  - Layer 1: rules starting from facts.
  - Layer 2: `domain.group_asset`, which may use the `controlled_by` inferences from layer 1, but
    only those that are pending or verified.
  - There are no cycles.
- At most 10 derivations are stored per relationship (the highest-confidence ones).
- An observed fact of the same type between the same entities prevails: the rule does not
  overwrite it.

## When it is recomputed

The engine recomputes **everything** on every pass, in the same transaction. A pass runs:

- when each collection module run finishes (`finish_run`);
- after every analyst decision;
- on request, with the "Recompute" button in the Inferences tab.

Inferences that can no longer be derived (e.g. because the analyst refuted a premise) are
**withdrawn**. Those the analyst verified, disputed or refuted are kept with their decision even if
they are no longer derived; their explanation says so.

When a pass adds or withdraws relationships, the activity log records a system entry
`inference.updated` with the counts.

## Analyst decisions

On **any** relationship, observed or inferred, from the inspector or the Inferences tab:

| Decision | Status | Effect |
|---|---|---|
| Verify | `analyst_verified` | Counts as a premise with confidence 1 |
| Dispute | `disputed` | Not used as a premise; shown in the graph in another color |
| Refute | `refuted` | Not used as a premise and not shown in the graph |
| Back to automatic | `observed`/`corroborated`/`inferred` | Recomputed from its observations or rules |

- Each decision is recorded in the hash-chained log (`relationship.status_changed`) with the
  previous status, the new one and an optional reason (at most 1,000 characters).
- Inferences are recomputed afterwards.
- The detached graph window is read-only: it shows explanations but makes no decisions.

## Explanation

`explain_relationship` answers "why does this relationship exist?":

- **Fact**: the observations supporting it (source, date, reliability, credibility).
- **Inference**: each derivation with its rule, description, premises (each with its status and
  confidence) and the computation `weight × weakest premise = confidence`.

## Schema (v4)

- `inference_derivation` (relationship, rule, confidence, date).
- `inference_premise` (derivation, position, premise relationship **or** observation).
- `relationship_support` still holds the union of the premises of each inference.

## What the engine does NOT derive (on purpose)

- **People**: it does not derive that an email belongs to a person in an organization, nor
  anything about natural persons.
- **Guilt by association**: a malicious reputation (Threat Intelligence) is not propagated to the
  domains sharing an IP; shared hosting would often make it false.
- **Co-hosting**: "domains on the same IP" is already visible in the graph as a two-edge path; an
  inferred edge would only add noise.

## Known limitations

- `same_as` does not merge entities or propagate their relationships: both stay in the graph,
  linked by the edge.
- The rules are in code: users cannot define them yet.
- The full recomputation is O(relationships): under 1 s with 30,000 relationships (`ghost-store`
  performance test). For much larger investigations it could be made incremental.
