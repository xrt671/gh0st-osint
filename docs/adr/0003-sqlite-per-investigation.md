# ADR 0003 — SQLite: one file per investigation plus a catalog

- Status: accepted

## Decision

- Each investigation is a self-contained SQLite file (`*.gh0st`).
- `catalog.db` stores the investigation index, the settings and the source configuration
  (references to secrets, never the secrets themselves).
- Access through `rusqlite` (SQLite embedded in the binary) with versioned migrations.
- A single writer per investigation (actor), concurrent reads in WAL mode.

## Alternatives

- A single global database: simplifies cross-case correlation, but makes complete export,
  duplication and deletion harder.
- DuckDB (OLAP), embedded graph databases (immature ecosystem), RocksDB/sled (no relational
  queries), PostgreSQL (requires a server).
- `sqlx`: needs a database at compile time for its checks; no advantage over `rusqlite` in a
  synchronous engine with one writer.

## Consequences

- Duplicate = `VACUUM INTO`; export = copy the file; deletion leaves nothing behind.
- Per-investigation encryption is possible with SQLCipher. Reviewed and deferred: it
  requires building SQLCipher with OpenSSL on every platform and managing each file's key (and
  its loss). Meanwhile, the operating system's disk encryption (BitLocker, LUKS) is recommended.
- Correlation across investigations requires an optional index in the catalog.
