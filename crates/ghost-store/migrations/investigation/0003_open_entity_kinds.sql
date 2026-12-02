-- v3: los tipos de entidad dejan de ser una lista cerrada en SQL.
--
-- Añadir un tipo nuevo (p. ej. `phone`) ya no exige migrar los archivos .gh0st: el catálogo de
-- tipos y su normalización viven en ghost-core. Aquí solo se exige un código bien formado.
-- SQLite no permite quitar un CHECK con ALTER TABLE: se reconstruye la tabla. db::migrate
-- desactiva las claves foráneas mientras migra y comprueba la integridad al terminar.

CREATE TABLE entity_v3 (
    id              TEXT PRIMARY KEY,
    kind            TEXT NOT NULL
                    CHECK (length(kind) BETWEEN 1 AND 32 AND kind NOT GLOB '*[^a-z_]*'),
    canonical_value TEXT NOT NULL,
    display_value   TEXT NOT NULL,
    attributes      TEXT NOT NULL DEFAULT '{}',
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    merged_into     TEXT REFERENCES entity (id),
    UNIQUE (kind, canonical_value)
) STRICT;

INSERT INTO entity_v3 (id, kind, canonical_value, display_value, attributes, first_seen, last_seen, merged_into)
SELECT id, kind, canonical_value, display_value, attributes, first_seen, last_seen, merged_into FROM entity;

DROP TABLE entity;
ALTER TABLE entity_v3 RENAME TO entity;

CREATE INDEX entity_kind ON entity (kind);
