-- v4: derivaciones del motor de inferencia.
--
-- Una relación inferida puede deducirse por varias reglas o con premisas distintas. Cada
-- derivación guarda su regla, su confianza y sus premisas (relaciones u observaciones) para
-- poder explicar la inferencia. El motor las recalcula por completo en cada pasada:
-- relationship_support sigue conteniendo la unión de las premisas.

CREATE TABLE inference_derivation (
    id              TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES relationship (id) ON DELETE CASCADE,
    rule_id         TEXT NOT NULL,
    confidence      REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    computed_at     TEXT NOT NULL
) STRICT;

CREATE TABLE inference_premise (
    derivation_id           TEXT NOT NULL REFERENCES inference_derivation (id) ON DELETE CASCADE,
    position                INTEGER NOT NULL,
    premise_relationship_id TEXT REFERENCES relationship (id),
    observation_id          TEXT REFERENCES observation (id),
    CHECK ((observation_id IS NULL) <> (premise_relationship_id IS NULL)),
    PRIMARY KEY (derivation_id, position)
) STRICT;

CREATE INDEX inference_derivation_relationship ON inference_derivation (relationship_id);
CREATE INDEX relationship_rule ON relationship (rule_id) WHERE rule_id IS NOT NULL;
