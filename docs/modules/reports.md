# Reports

Code:

- `crates/ghost-report/` (templates in `templates/`)
- `crates/ghost-store/src/report_data.rs`
- `crates/ghost-engine/src/report.rs`
- `src-tauri/src/commands/report.rs`
- `ui/features/reports/`

## What it does

Generates an intelligence report of the active investigation in three formats (ADR 0007):

| Format | Purpose | Engine |
|---|---|---|
| **PDF** | Delivery | Embedded Typst with its fonts; no browser or network |
| **HTML** | Reading in a browser | minijinja with autoescaping; self-contained, no scripts or external resources |
| **JSON** | Other tools | serde; versioned `gh0st-report` schema (`schemaVersion`) |

The analyst chooses:

- title and author (optional);
- **TLP 2.0** classification (CLEAR, GREEN, AMBER, AMBER+STRICT, RED);
- report language (Spanish or English);
- conclusions: the analyst's free text. GH0ST does not write conclusions for them.

For the content they can decide:

- whether to include inferred and refuted relationships (the latter marked as such);
- whether to include notes, the evidence annex and breach exposure (the latter off by default);
- partial redaction of email addresses;
- a minimum confidence for relationships.

A preview shows at all times how many items will be included.

## Structure

1. **Cover**:
   - TLP classification, title, target, investigation, author, date, tool and OPSEC profile;
   - activity log integrity: hash chain verified, number of entries and the hash of the last one,
     which serves as an anchor.
2. **Executive summary**: the analyst's conclusions, figures and entities by kind.
3. **Scope and methodology**:
   - what reliability (Admiralty A–F), credibility (1–6), relationship statuses and confidence
     mean;
   - runs (module, input, result);
   - sources with their OPSEC class, reliability and number of observations.
4. **Investigated entities**: the inputs of any run, each with its data (not its relationships),
   its sources and when it was last seen. What did not appear in the last query is marked.
5. **Relationships**:
   - source, type, target, status and confidence;
   - basis: the sources asserting it, or the rule it is derived from.
6. **Indicator reputation**: each source's latest verdict, with no combined score.
7. **Analyst decisions**: verifications, disputes and refutations, from the activity log.
8. **Analyst notes**.
9. **Limitations** of open sources and of what was omitted.
10. **Evidence annex**: every original response stored, with source, date, request and SHA-256.

Limits: 3,000 relationships (the highest-confidence ones), 300 data items per entity and 2,000
pieces of evidence. If anything is cut, the report says so.

## Security and privacy

- **No network**: the report is composed locally.
- **The Typst world is closed**: only the template and `data.json` exist. There is no access to
  disk, packages or network, and the date is not read from the system.
- **Data is not markup**: the Typst template reads the data with `json("data.json")`, so a TXT
  record containing `#set page(...)` or `$x$` is printed verbatim. In HTML, minijinja escapes
  everything (including the title the analyst writes) and the page carries a CSP:
  `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none';
  form-action 'none'`. Both are tested.
- **Email redaction**:
  - `a***@example.com` in every text;
  - also standalone local parts (e.g. the "local part" field from Email Intelligence), if they
    have at least 4 characters.

  This is a minimization measure, not anonymization: a report may contain other personal data
  (document authors, names in metadata). It must be reviewed before sharing.
- **Breaches**: excluded by default, because they are personal data.
- **File path**: chosen by the user in the system dialog; the WebView never specifies paths.
- **Chain of custody**: every export is recorded in the hash-chained activity log
  (`report.exported`) with the format, the title and the **file's SHA-256**. This makes it possible
  to prove later what was delivered.

## Texts

The templates carry no strings of their own. They use the interface's: `report.*`, `kind.*`,
`predicate.*`, `relationship.*`, `status.*`, `rule.*`, `threat.verdict.*`, `domain.class.*`,
`domain.status.*` and `opsec.*`, plus the module names. The interface sends them with the request
in the language chosen for the report. If a string is missing, the code is shown.

## Known limitations

- Some data values are source codes and are not translated (e.g. `low`).
- The PDF uses the fonts bundled with Typst (Libertinus Serif and DejaVu Sans Mono); text in
  non-Latin scripts may be rendered with fallback fonts.
- No customizable templates or custom logo.
- Typst adds several MB to the binary (ADR 0007). Its fonts (Libertinus Serif, DejaVu Sans Mono…)
  are licensed under SIL OFL 1.1, whose text ships in `THIRD-PARTY-NOTICES.txt` with every
  installer.
