-- v2: configuración de la aplicación (clave → valor JSON).
CREATE TABLE setting (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
