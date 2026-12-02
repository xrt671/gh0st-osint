-- v6: índices para consultar los apoyos de una relación.
--
-- Los índices únicos de relationship_support son parciales (`WHERE observation_id IS NOT
-- NULL`, `WHERE premise_relationship_id IS NOT NULL`): SQLite no puede usarlos para buscar
-- solo por relationship_id, así que contar los apoyos de cada relación recorría la tabla
-- entera (20 s en una entidad con 6000 relaciones).

CREATE INDEX relationship_support_relationship ON relationship_support (relationship_id);
CREATE INDEX relationship_support_observation_lookup ON relationship_support (observation_id)
    WHERE observation_id IS NOT NULL;
CREATE INDEX relationship_support_premise_lookup ON relationship_support (premise_relationship_id)
    WHERE premise_relationship_id IS NOT NULL;
