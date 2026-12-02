# Organization Intelligence module

## What it does

1. **Search** by name or LEI in GLEIF. Returns candidates (legal name, LEI, country, city,
   business register, status) so the analyst can pick the right entity. The search is **not
   stored** in the investigation.
2. **Investigation** of the chosen entity, identified by its LEI (no name ambiguity):

| Step | Source | OPSEC class | Reliability |
|---|---|---|---|
| LEI record | GLEIF (`api.gleif.org`) | `third_party_passive` | A |
| Public profile | Wikidata (through property P1278 = LEI) | `third_party_passive` | C |

Both steps run in parallel with the shared lifecycle. Neither contacts the organization, so no
OPSEC profile blocks them.

3. **Assets in the investigation**: the relationships the graph already has with the organization
   (domains registered through a registrar, certificates issued in its name, netblocks and
   autonomous systems it holds, attributed documents…). It makes no queries.

The **Organizations in the investigation** list includes every `organization` entity, including
those found by other modules. If they have an LEI they can be investigated directly; otherwise the
button searches their name in GLEIF. Parents and subsidiaries with an LEI can also be investigated
from the view, so the group can be walked level by level.

## GLEIF

- Record: legal name, other names, jurisdiction, legal form (ELF code, ISO 20275), category, entity
  and LEI status, business register number and its authority (GLEIF RA code), legal and
  headquarters address, LEI issue date.
- Structure: direct parent, ultimate parent and direct subsidiaries (the first 100; warning if
  there are more). Parents and subsidiaries are stored with their LEI and country. A 404 means
  "not declared", not an error.
- Free API without a key; limit of 60 requests/minute (spaced 1 s apart). 4 requests per
  organization.

## Wikidata

- The item with that LEI is searched (`haswbstatement:P1278=<LEI>`); if there is none, the step
  ends with a note and no data. There is no search by name.
- Extracted: official website (P856 → `domain` entity, without `www.`), description, industry
  (P452), inception (P571), country (P17), headquarters (P159), listing (P414 with its ticker
  P249), corporate accounts (X, LinkedIn, Facebook, Instagram, YouTube, GitHub), parent (P749) and
  subsidiaries (P355, the first 40).
- Deprecated statements or those with an end date (P582) are ignored; if there are preferred ones,
  only those are used.
- **People are not extracted** (founders, executives, individual shareholders).
- It is collaborative: reliability C and credibility 3; the interface says so.

## Entities and relationships

| Predicate | Subject → object | Relationship |
|---|---|---|
| `org.lei`, `org.legal_name`, `org.other_name`, `org.jurisdiction`, `org.legal_form`, `org.category`, `org.entity_status`, `org.lei_status`, `org.registered_as`, `org.legal_address`, `org.headquarters_address`, `org.country`, `org.lei_registered` | organization → literal | — |
| `org.parent` | subsidiary → parent (GLEIF and Wikidata) | `subsidiary_of` |
| `org.ultimate_parent` | organization → ultimate parent | `ultimately_controlled_by` |
| `org.website` | organization → domain | `official_website` |
| `org.wikidata`, `org.description`, `org.industry`, `org.inception`, `org.headquarters`, `org.country_name`, `org.listing`, `org.social` | organization → literal | — |

The organization is identified by its normalized legal name (as in the other modules), so the same
GLEIF entity converges with the one found in an OV/EV certificate or a RIR record if the name
matches. Different names of the same company ("Telefónica" versus "TELEFONICA SA") are different
entities. The inference engine links them with a `same_as` relationship by equivalent
name or by another name registered in GLEIF, unless they have different LEIs
([`inference.md`](inference.md)).

## Known limitations

- Only entities with an LEI (in practice, companies with financial or regulated activity). Those
  without one are seen through what other modules provide.
- GLEIF relationships are those declared by the entity itself; there are legitimate reporting
  exceptions.
- The legal form is shown as an untranslated ELF code.
- No national business registers or OpenCorporates (they require a key or have restrictive
  licenses); they can be added as sources.
