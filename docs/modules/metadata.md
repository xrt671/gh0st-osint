# Metadata Intelligence module

Interface section: **Metadata Analysis**.

## What it does

The input is one or more **local files** (up to 50 per batch) chosen through the system dialog,
which the engine opens (the WebView never sends or receives paths). For each file:

1. It is opened **read-only** and **MD5, SHA-1 and SHA-256** are computed in a single pass.
2. The format is identified by its **content** (signature), not by its extension.
3. Its metadata is extracted in memory with `crates/ghost-metadata` (pure Rust, no network).
4. **Sensitive information** contained in the extracted values is detected.
5. Everything is stored as observations on the `document` entity (key: SHA-256).

| Step | Source | OPSEC class |
|---|---|---|
| File metadata | `file_metadata` (local) | `local` |

Being local, no OPSEC profile blocks it.

What is **never** done: modifying the file, executing it, opening it with another application,
copying it into the investigation, following its external links or templates, or storing its path
(which usually contains the investigator's user name). Only the file name is stored.

## Formats

| Format | What is read |
|---|---|
| JPEG, TIFF, PNG, WebP, HEIF/HEIC | EXIF (`kamadak-exif`): camera, software, dates, author, serial numbers, GPS |
| PNG | `tEXt`, `zTXt`, `iTXt` and `tIME` chunks |
| Any (except ZIP) | Embedded XMP packets (`<x:xmpmeta>`) |
| PDF | Version, encryption, incremental updates, `/Info` dictionary (also inside compressed object streams) and **its previous versions**, XMP streams (`/Type /Metadata`) |
| DOCX, XLSX, PPTX | `docProps/core.xml`, `app.xml` and `custom.xml`; comment and revision authors (`w:author`, `commentAuthors`, `persons`); external relationships in the `*.rels` files (attached templates, hyperlinks, linked objects) |
| ODT, ODS, ODP | `meta.xml` (initial author, last editor, generator, template, user fields) and change and annotation authors in `content.xml` |
| Other | Only hashes, size and type |

Incremental updates to a PDF leave previous versions of the objects in the file: if the `Info`
dictionary changed (another author, another program), the previous versions appear as
`pdf.previous.*`.

## Sensitive information

Patterns are searched only in the extracted metadata values, not in the document's content:

| Type | Example | Where it comes from |
|---|---|---|
| Person | `Ana García` | author, last editor, comments, revisions, who printed it |
| Email | `ana@example.com` | any value |
| System user | `jdoe` | paths `C:\Users\<user>\…`, `/home/<user>/…` |
| Local path | `C:\Users\jdoe\AppData\…\Normal.dotm` | templates, links, linked objects |
| Internal network path | `\\fileserver01\finance\…` | same; the server is kept as a detail |
| URL | `https://intranet.example.com/…` | schema namespaces (W3C, Adobe, OOXML…) are ignored |
| GPS location | `40.416800, -3.703800` | EXIF |
| Serial number | `123456` | EXIF/XMP (camera body and lens) |

Emails, the domains of URLs and network paths, and public IPs are also linked as entities
(`mentions`) to correlate them with the other modules. Internal servers without a public domain
(`\\srv01`) remain findings only.

## Provenance

- Artifact 0: JSON description of the file (name without path, size, format, hashes, format
  properties, warnings and findings).
- Following artifacts: **the original metadata blocks** exactly as they were in the file (EXIF in
  TIFF, XMP packet, PDF `Info` dictionary, `docProps/core.xml`…), at most 1 MB each. From
  `word/document.xml` and `content.xml` only the list of authors is stored, not the content.
- What the file declares about itself can be forged: credibility 2 (probably true). Facts about
  the file itself (hashes, size, format) have credibility 1; entities extracted by pattern, 3.

## Entities and relationships

| Predicate | Subject → object | Relationship |
|---|---|---|
| `file.name`, `file.size`, `file.format`, `file.media_type`, `file.md5`, `file.sha1`, `file.sha256` | document → literal | — |
| `file.property` (`key` qualifier: `pdf.version`, `pdf.encrypted`, `pdf.incremental_updates`, `pdf.info_versions`) | document → literal | — |
| `metadata.author`, `metadata.last_editor`, `metadata.person`, `metadata.software`, `metadata.created`, `metadata.modified`, `metadata.title`, `metadata.subject`, `metadata.keywords`, `metadata.device`, `metadata.serial`, `metadata.template`, `metadata.external_link` | document → literal | — |
| `metadata.field` (fields without a known role; `key` qualifier) | document → literal | — |
| `metadata.organization` | document → organization | `attributed_to` |
| `metadata.gps` | document → literal (`lat, lon`; qualifiers with altitude) | — |
| `metadata.finding.<type>` (`person`, `email`, `username`, `local_path`, `network_path`, `url`, `location`, `serial`; one predicate per type so that the same value with two meanings is not merged) | document → literal | — |
| `metadata.mentions_email`, `metadata.mentions_domain`, `metadata.mentions_ip` | document → email / domain / IP | `mentions` |

Common qualifiers: `key` (original name: `exif.Model`, `pdf.Producer`, `core.creator`), `segment`
(block it comes from) and `normalized` (dates in ISO 8601).

Entity: `document`, key `document:<sha256>`. The same file under another name is the same entity
(names accumulate in `file.name`). No schema changes.

## Security against hostile files

- Parsers in safe Rust (`unsafe_code = "forbid"` in the workspace; the dependencies are pure
  Rust). XML with `quick-xml` without DTDs or external entities (no XXE or "billion laughs").
- Limits (`ghost_metadata::Limits`): 128 MB analyzable (larger files are only identified by hash),
  64 MB decompressed in total and 16 MB per part (ZIP and PDF stream bombs), 20,000 ZIP entries,
  nesting depth 32 for PDF and 256 for XML, 2,000 fields, 2,000 characters per value.
- Each parser runs isolated with `catch_unwind`: a failure becomes a warning and the others carry
  on. Robustness tests with truncated and mutated files (`tests/formats.rs`).
- **Isolated subprocess**: the application relaunches itself with
  `--gh0st-metadata-worker`, passes it the content over stdin and receives the report as JSON over
  stdout. The worker opens no files, network or investigation. If it takes longer than 30 s it is
  stopped (`timeout`); if it fails or returns something invalid, the file is marked
  `parser_crashed`. The application is never affected.
- **Continuous fuzzing**: `fuzz/` (cargo-fuzz, `cargo +nightly fuzz run analyze`), weekly in CI;
  the regular tests also include truncated and mutated inputs.

## Known limitations

- Only metadata blocks are read: no text is extracted from the content and no sensitive data is
  searched in it.
- Encrypted PDFs: the `Info` dictionary is not decrypted (this is indicated); XMP is read if it is
  not encrypted.
- Images embedded in Office documents (`word/media/…`) are not analyzed.
- No map: GPS coordinates are shown as text (the interface loads no remote content).
- No manufacturer MakerNotes, no video/audio.
