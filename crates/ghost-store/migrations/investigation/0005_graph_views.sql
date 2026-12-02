-- v5: vistas guardadas del mapa interactivo.
--
-- El estado (filtros, foco, posiciones de los nodos, cámara) es un objeto JSON que define la
-- interfaz: el almacén solo comprueba que es un objeto y limita su tamaño.

CREATE TABLE graph_view (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 120),
    state      TEXT NOT NULL CHECK (json_valid(state) AND json_type(state) = 'object'),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
