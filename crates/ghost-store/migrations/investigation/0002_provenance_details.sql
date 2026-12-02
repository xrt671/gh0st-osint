-- v2: datos que necesitan los módulos de recolección.

-- Fuente concreta de cada observación (una ejecución puede consultar varias fuentes).
ALTER TABLE observation ADD COLUMN source_id TEXT REFERENCES source (id);
-- Datos adicionales del hecho (prioridad MX, TTL, fechas de certificados…), objeto JSON.
ALTER TABLE observation ADD COLUMN qualifiers TEXT NOT NULL DEFAULT '{}';
-- Fuentes del mismo grupo no se corroboran entre sí (p. ej. dos buscadores de logs CT).
ALTER TABLE source ADD COLUMN independence_group TEXT NOT NULL DEFAULT '';

CREATE INDEX observation_run ON observation (run_id);
CREATE INDEX observation_predicate ON observation (subject_id, predicate);
CREATE INDEX collection_run_input ON collection_run (input_entity_id);
