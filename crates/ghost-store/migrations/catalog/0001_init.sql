-- Catálogo de GH0ST (catalog.db) — esquema v1.
-- Índice de investigaciones (caché de los metadatos de cada .gh0st) y auditoría de la aplicación.

-- 'GHSC'
PRAGMA application_id = 1195922243;

CREATE TABLE investigation (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    objective      TEXT NOT NULL,
    opsec_profile  TEXT NOT NULL,
    file_name      TEXT NOT NULL UNIQUE,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    last_opened_at TEXT
) STRICT;

-- Operaciones que no pueden registrarse dentro de la propia investigación (p. ej. su borrado).
CREATE TABLE audit_event (
    seq              INTEGER PRIMARY KEY,
    ts               TEXT NOT NULL,
    action           TEXT NOT NULL,
    investigation_id TEXT,
    details          TEXT NOT NULL DEFAULT '{}'
) STRICT;
