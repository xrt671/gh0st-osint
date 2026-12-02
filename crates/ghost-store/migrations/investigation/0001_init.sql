-- Archivo de investigación GH0ST (.gh0st) — esquema v1.
-- Modelo documentado en docs/data-model.md. Las tablas son STRICT: SQLite rechaza tipos erróneos.

-- 'GHST': identifica el archivo como investigación GH0ST al importarlo.
PRAGMA application_id = 1195922260;

CREATE TABLE investigation_meta (
    singleton     INTEGER PRIMARY KEY CHECK (singleton = 1),
    id            TEXT NOT NULL,
    name          TEXT NOT NULL,
    objective     TEXT NOT NULL,
    description   TEXT NOT NULL,
    opsec_profile TEXT NOT NULL CHECK (opsec_profile IN ('strict', 'standard', 'active')),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    created_with  TEXT NOT NULL
) STRICT;

-- ── Procedencia ────────────────────────────────────────────────────────────────────────────

-- Fuentes consultadas. reliability: escala Admiralty (A = totalmente fiable … F = no evaluable).
CREATE TABLE source (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    class       TEXT NOT NULL
                CHECK (class IN ('local', 'third_party_passive', 'target_indirect', 'target_direct')),
    reliability TEXT NOT NULL CHECK (reliability IN ('A', 'B', 'C', 'D', 'E', 'F')),
    url         TEXT
) STRICT;

-- Una ejecución de un módulo sobre una entidad de entrada.
CREATE TABLE collection_run (
    id              TEXT PRIMARY KEY,
    module          TEXT NOT NULL,
    input_entity_id TEXT REFERENCES entity (id),
    params          TEXT NOT NULL DEFAULT '{}',
    opsec_profile   TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    status          TEXT NOT NULL
                    CHECK (status IN ('running', 'ok', 'partial', 'error', 'cancelled')),
    error_detail    TEXT
) STRICT;

-- Respuesta original de una fuente, comprimida. Inmutable.
CREATE TABLE raw_artifact (
    id              TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL REFERENCES collection_run (id),
    source_id       TEXT NOT NULL REFERENCES source (id),
    fetched_at      TEXT NOT NULL,
    request_summary TEXT NOT NULL,
    media_type      TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    body_zstd       BLOB NOT NULL
) STRICT;

-- Entidad canónica y deduplicada.
CREATE TABLE entity (
    id              TEXT PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN (
                        'domain', 'ip', 'netblock', 'asn', 'certificate', 'organization',
                        'email', 'document', 'indicator', 'url')),
    canonical_value TEXT NOT NULL,
    display_value   TEXT NOT NULL,
    attributes      TEXT NOT NULL DEFAULT '{}',
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    merged_into     TEXT REFERENCES entity (id),
    UNIQUE (kind, canonical_value)
) STRICT;

-- Afirmación atómica sujeto–predicado–objeto hecha por una fuente. Inmutable.
-- credibility: escala Admiralty (1 = confirmada … 6 = no evaluable).
CREATE TABLE observation (
    id              TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL REFERENCES collection_run (id),
    raw_artifact_id TEXT REFERENCES raw_artifact (id),
    subject_id      TEXT NOT NULL REFERENCES entity (id),
    predicate       TEXT NOT NULL,
    object_id       TEXT REFERENCES entity (id),
    object_value    TEXT,
    observed_at     TEXT NOT NULL,
    method          TEXT NOT NULL,
    transformations TEXT NOT NULL DEFAULT '[]',
    credibility     INTEGER NOT NULL CHECK (credibility BETWEEN 1 AND 6),
    -- El objeto es una entidad o un valor literal, nunca ambos ni ninguno.
    CHECK ((object_id IS NULL) <> (object_value IS NULL))
) STRICT;

-- Arista del grafo. Una inferencia siempre referencia la regla que la produjo.
CREATE TABLE relationship (
    id         TEXT PRIMARY KEY,
    from_id    TEXT NOT NULL REFERENCES entity (id),
    to_id      TEXT NOT NULL REFERENCES entity (id),
    kind       TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN (
                   'observed', 'corroborated', 'analyst_verified', 'inferred', 'disputed', 'refuted')),
    confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    rule_id    TEXT,
    CHECK (status <> 'inferred' OR rule_id IS NOT NULL),
    UNIQUE (from_id, to_id, kind)
) STRICT;

-- Qué sostiene una relación: observaciones (hechos) o relaciones premisa (inferencias).
CREATE TABLE relationship_support (
    relationship_id         TEXT NOT NULL REFERENCES relationship (id) ON DELETE CASCADE,
    observation_id          TEXT REFERENCES observation (id),
    premise_relationship_id TEXT REFERENCES relationship (id),
    CHECK ((observation_id IS NULL) <> (premise_relationship_id IS NULL))
) STRICT;

CREATE UNIQUE INDEX relationship_support_observation
    ON relationship_support (relationship_id, observation_id) WHERE observation_id IS NOT NULL;
CREATE UNIQUE INDEX relationship_support_premise
    ON relationship_support (relationship_id, premise_relationship_id)
    WHERE premise_relationship_id IS NOT NULL;

CREATE INDEX entity_kind ON entity (kind);
CREATE INDEX observation_subject ON observation (subject_id);
CREATE INDEX observation_object ON observation (object_id) WHERE object_id IS NOT NULL;
CREATE INDEX relationship_from ON relationship (from_id);
CREATE INDEX relationship_to ON relationship (to_id);

-- ── Trabajo del analista ───────────────────────────────────────────────────────────────────

CREATE TABLE note (
    id          TEXT PRIMARY KEY,
    target_kind TEXT NOT NULL
                CHECK (target_kind IN ('investigation', 'entity', 'relationship', 'observation')),
    target_id   TEXT,
    body        TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    CHECK ((target_kind = 'investigation') = (target_id IS NULL))
) STRICT;

CREATE INDEX note_target ON note (target_kind, target_id);

-- Historial de actividad append-only, encadenado por hash (SHA-256 de prev_hash + campos).
CREATE TABLE activity_log (
    seq         INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL CHECK (actor IN ('analyst', 'system')),
    action      TEXT NOT NULL,
    target_kind TEXT,
    target_id   TEXT,
    details     TEXT NOT NULL DEFAULT '{}',
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL UNIQUE
) STRICT;

-- ── Inmutabilidad ──────────────────────────────────────────────────────────────────────────

CREATE TRIGGER activity_log_no_update BEFORE UPDATE ON activity_log
BEGIN SELECT RAISE(ABORT, 'activity_log es append-only'); END;
CREATE TRIGGER activity_log_no_delete BEFORE DELETE ON activity_log
BEGIN SELECT RAISE(ABORT, 'activity_log es append-only'); END;

CREATE TRIGGER observation_no_update BEFORE UPDATE ON observation
BEGIN SELECT RAISE(ABORT, 'observation es inmutable'); END;
CREATE TRIGGER observation_no_delete BEFORE DELETE ON observation
BEGIN SELECT RAISE(ABORT, 'observation es inmutable'); END;

CREATE TRIGGER raw_artifact_no_update BEFORE UPDATE ON raw_artifact
BEGIN SELECT RAISE(ABORT, 'raw_artifact es inmutable'); END;
CREATE TRIGGER raw_artifact_no_delete BEFORE DELETE ON raw_artifact
BEGIN SELECT RAISE(ABORT, 'raw_artifact es inmutable'); END;
