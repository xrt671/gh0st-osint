//! Consultas de lectura para la interfaz: vista de dominio, procedencia de una entidad,
//! artefactos originales y grafo.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ghost_core::entity::{entity_key, is_subdomain, registrable_domain};
use ghost_core::provenance::{
    Credibility, Reliability, combine_independent, observation_confidence,
};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::error::{Result, StoreError};
use crate::file::InvestigationFile;

pub(crate) fn count(value: i64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct EntitySummary {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub first_seen: String,
    pub last_seen: String,
}

/// Un hecho agregado: mismo predicado y mismo objeto, visto una o varias veces.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct FactView {
    pub predicate: String,
    pub value: String,
    /// Entidad objeto, si el valor es una entidad.
    pub object_entity_id: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub observations: u32,
    pub sources: Vec<String>,
    /// JSON de los calificadores de la observación más reciente.
    pub qualifiers: String,
    /// Visto en la consulta más reciente de este tipo de datos.
    pub current: bool,
    /// Estado y confianza de la relación, si el hecho produce una.
    pub status: Option<String>,
    pub confidence: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct RunView {
    pub id: String,
    pub module: String,
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub opsec_profile: String,
    /// JSON con el resultado por fuente.
    pub summary: Option<String>,
    pub observations: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct DomainView {
    pub domain: Option<EntitySummary>,
    pub registrable: Option<EntitySummary>,
    pub dns: Vec<FactView>,
    /// Datos de registro (del dominio registrable).
    pub registration: Vec<FactView>,
    /// Subdominios vistos en Certificate Transparency.
    pub subdomains: Vec<FactView>,
    pub runs: Vec<RunView>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InvestigatedTarget {
    pub entity_id: String,
    pub value: String,
    /// Forma canónica (la que aceptan los comandos; p. ej. el SHA-256 de un documento).
    pub canonical: String,
    pub last_run_at: String,
    pub runs: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ObservationView {
    pub id: String,
    pub predicate: String,
    /// `subject` si la entidad es el sujeto; `object` si es el objeto.
    pub role: String,
    /// La otra parte de la afirmación (entidad o literal).
    pub counterpart: String,
    pub counterpart_entity_id: Option<String>,
    pub observed_at: String,
    pub method: String,
    pub credibility: u8,
    pub transformations: String,
    pub qualifiers: String,
    pub source_id: Option<String>,
    pub source_name: Option<String>,
    pub source_reliability: Option<String>,
    pub run_id: String,
    pub artifact_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct RelationshipView {
    pub id: String,
    pub kind: String,
    /// `out` si la entidad es el origen.
    pub direction: String,
    pub counterpart: String,
    pub counterpart_entity_id: String,
    pub counterpart_kind: String,
    pub status: String,
    pub confidence: f64,
    pub first_seen: String,
    pub last_seen: String,
    pub support: u32,
    /// Regla que la produjo, si es una inferencia.
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct EntityProvenance {
    pub entity: EntitySummary,
    pub relationships: Vec<RelationshipView>,
    pub observations: Vec<ObservationView>,
    /// Hay más observaciones que las devueltas.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ArtifactView {
    pub id: String,
    pub source_id: String,
    pub fetched_at: String,
    pub request_summary: String,
    pub media_type: String,
    pub sha256: String,
    pub size_bytes: u32,
    /// Contenido como texto (o volcado hexadecimal si es binario), recortado.
    pub content: String,
    pub binary: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct GraphNode {
    pub id: String,
    /// Identificador normalizado `<tipo>:<forma canónica>`, estable entre investigaciones.
    pub key: String,
    pub kind: String,
    /// Papel derivado del dato: `subdomain` (dominio no registrable), `registrar`
    /// (organización con la que se registra algún dominio) o `certificate_authority`
    /// (organización que emite algún certificado).
    pub role: Option<String>,
    pub label: String,
    pub first_seen: String,
    pub last_seen: String,
    /// Confianza en la entidad según las fuentes que la mencionan (`null` si solo la
    /// introdujo el analista).
    pub confidence: Option<f64>,
    /// Nombres de las fuentes que la mencionan.
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub kind: String,
    pub status: String,
    pub confidence: f64,
    pub first_seen: String,
    pub last_seen: String,
    /// Nombres de las fuentes de las observaciones que la sostienen.
    pub sources: Vec<String>,
    /// Regla que la produjo, si es una inferencia.
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct GraphData {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    /// El grafo supera el máximo de aristas solicitado.
    pub truncated: bool,
}

const MAX_OBSERVATIONS: u32 = 500;
const MAX_ARTIFACT_TEXT: usize = 512 * 1024;
const MAX_ARTIFACT_HEX: usize = 16 * 1024;

impl InvestigationFile {
    pub(crate) fn entity_by_value(
        &self,
        kind: &str,
        canonical: &str,
    ) -> Result<Option<EntitySummary>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, kind, display_value, first_seen, last_seen FROM entity
                 WHERE kind = ?1 AND canonical_value = ?2",
                params![kind, canonical],
                read_entity,
            )
            .optional()?)
    }

    fn entity_by_id(&self, id: &str) -> Result<EntitySummary> {
        self.conn
            .query_row(
                "SELECT id, kind, display_value, first_seen, last_seen FROM entity WHERE id = ?1",
                [id],
                read_entity,
            )
            .optional()?
            .ok_or_else(|| StoreError::Corrupt(format!("entidad {id} inexistente")))
    }

    /// Hechos agregados de una entidad sujeto cuyos predicados empiezan por `prefix`.
    pub(crate) fn facts(&self, subject_id: &str, prefix: &str) -> Result<Vec<FactView>> {
        let pattern = format!("{prefix}%");
        let latest_run: Option<String> = self
            .conn
            .query_row(
                "SELECT run_id FROM observation WHERE subject_id = ?1 AND predicate LIKE ?2
                 ORDER BY observed_at DESC LIMIT 1",
                params![subject_id, pattern],
                |r| r.get(0),
            )
            .optional()?;
        let mut stmt = self.conn.prepare(
            "SELECT o.predicate,
                    coalesce(e.display_value, o.object_value),
                    o.object_id,
                    min(o.observed_at),
                    max(o.observed_at),
                    count(*),
                    group_concat(DISTINCT coalesce(s.name, o.source_id)),
                    o.qualifiers,
                    max(o.run_id = ?3),
                    max(rel.status),
                    max(rel.confidence)
             FROM observation o
             LEFT JOIN entity e ON e.id = o.object_id
             LEFT JOIN source s ON s.id = o.source_id
             -- La relación que sostiene cada observación (si produce una), sea cual sea su
             -- predicado: no hay correspondencia predicado → relación fija en el almacén.
             LEFT JOIN relationship_support rs ON rs.observation_id = o.id
             LEFT JOIN relationship rel ON rel.id = rs.relationship_id
             WHERE o.subject_id = ?1 AND o.predicate LIKE ?2
             GROUP BY o.predicate, coalesce(o.object_id, o.object_value)
             ORDER BY o.predicate, 2",
        )?;
        let rows = stmt.query_map(
            params![subject_id, pattern, latest_run.unwrap_or_default()],
            |r| {
                Ok(FactView {
                    predicate: r.get(0)?,
                    value: r.get(1)?,
                    object_entity_id: r.get(2)?,
                    first_seen: r.get(3)?,
                    last_seen: r.get(4)?,
                    observations: count(r.get(5)?),
                    sources: split_list(r.get::<_, Option<String>>(6)?),
                    qualifiers: r.get(7)?,
                    current: r.get::<_, Option<bool>>(8)?.unwrap_or(false),
                    status: r.get(9)?,
                    confidence: r.get(10)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn domain_view(&self, canonical: &str) -> Result<DomainView> {
        let domain = self.entity_by_value("domain", canonical)?;
        let registrable = match registrable_domain(canonical) {
            Some(r) if r != canonical => self.entity_by_value("domain", &r)?,
            _ => domain.clone(),
        };
        let Some(entity) = &domain else {
            return Ok(DomainView {
                domain: None,
                registrable,
                dns: Vec::new(),
                registration: Vec::new(),
                subdomains: Vec::new(),
                runs: Vec::new(),
            });
        };

        let dns = self.facts(&entity.id, "dns.")?;
        let registration = match &registrable {
            Some(r) => self.facts(&r.id, "registration.")?,
            None => Vec::new(),
        };

        let mut stmt = self.conn.prepare(
            "SELECT 'ct.subdomain_of', e.display_value, e.id, min(o.observed_at), max(o.observed_at),
                    count(*), group_concat(DISTINCT coalesce(s.name, o.source_id)), o.qualifiers,
                    rel.status, rel.confidence
             FROM observation o
             JOIN entity e ON e.id = o.subject_id
             LEFT JOIN source s ON s.id = o.source_id
             LEFT JOIN relationship rel ON rel.from_id = o.subject_id AND rel.to_id = o.object_id
                  AND rel.kind = 'subdomain_of'
             WHERE o.predicate = 'ct.subdomain_of' AND o.object_id = ?1
             GROUP BY e.id
             ORDER BY e.canonical_value",
        )?;
        let subdomains = stmt
            .query_map([&entity.id], |r| {
                Ok(FactView {
                    predicate: r.get(0)?,
                    value: r.get(1)?,
                    object_entity_id: r.get(2)?,
                    first_seen: r.get(3)?,
                    last_seen: r.get(4)?,
                    observations: count(r.get(5)?),
                    sources: split_list(r.get::<_, Option<String>>(6)?),
                    qualifiers: r.get(7)?,
                    current: true,
                    status: r.get(8)?,
                    confidence: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(DomainView {
            runs: self.runs_for(&entity.id)?,
            domain,
            registrable,
            dns,
            registration,
            subdomains,
        })
    }

    pub(crate) fn runs_for(&self, entity_id: &str) -> Result<Vec<RunView>> {
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.module, r.status, r.started_at, r.finished_at, r.opsec_profile, r.error_detail,
                    (SELECT count(*) FROM observation o WHERE o.run_id = r.id)
             FROM collection_run r WHERE r.input_entity_id = ?1 ORDER BY r.started_at DESC",
        )?;
        let rows = stmt.query_map([entity_id], |r| {
            Ok(RunView {
                id: r.get(0)?,
                module: r.get(1)?,
                status: r.get(2)?,
                started_at: r.get(3)?,
                finished_at: r.get(4)?,
                opsec_profile: r.get(5)?,
                summary: r.get(6)?,
                observations: count(r.get(7)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn investigated(&self, module: &str) -> Result<Vec<InvestigatedTarget>> {
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.display_value, max(r.started_at), count(*), e.canonical_value
             FROM collection_run r JOIN entity e ON e.id = r.input_entity_id
             WHERE r.module = ?1 GROUP BY e.id ORDER BY max(r.started_at) DESC",
        )?;
        let rows = stmt.query_map([module], |r| {
            Ok(InvestigatedTarget {
                entity_id: r.get(0)?,
                value: r.get(1)?,
                canonical: r.get(4)?,
                last_run_at: r.get(2)?,
                runs: count(r.get(3)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Relaciones de una entidad en ambos sentidos (como mucho 2000).
    pub(crate) fn relationships_of(&self, entity_id: &str) -> Result<Vec<RelationshipView>> {
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.kind, CASE WHEN r.from_id = ?1 THEN 'out' ELSE 'in' END,
                    e.display_value, e.id, e.kind, r.status, r.confidence, r.first_seen, r.last_seen,
                    (SELECT count(*) FROM relationship_support rs WHERE rs.relationship_id = r.id),
                    r.rule_id
             -- Dos ramas indexadas en lugar de `from_id = ?1 OR to_id = ?1` (que obliga a
             -- recorrer la tabla en entidades muy conectadas).
             FROM (SELECT id FROM relationship WHERE from_id = ?1
                   UNION SELECT id FROM relationship WHERE to_id = ?1) m
             JOIN relationship r ON r.id = m.id
             JOIN entity e ON e.id = CASE WHEN r.from_id = ?1 THEN r.to_id ELSE r.from_id END
             ORDER BY r.kind, e.canonical_value
             LIMIT 2000",
        )?;
        let relationships: Vec<RelationshipView> = stmt
            .query_map([entity_id], |r| {
                Ok(RelationshipView {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    direction: r.get(2)?,
                    counterpart: r.get(3)?,
                    counterpart_entity_id: r.get(4)?,
                    counterpart_kind: r.get(5)?,
                    status: r.get(6)?,
                    confidence: r.get(7)?,
                    first_seen: r.get(8)?,
                    last_seen: r.get(9)?,
                    support: count(r.get(10)?),
                    rule_id: r.get(11)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(relationships)
    }

    pub(crate) fn entity_provenance(&self, entity_id: &str) -> Result<EntityProvenance> {
        let entity = self.entity_by_id(entity_id)?;
        let relationships = self.relationships_of(entity_id)?;

        let mut stmt = self.conn.prepare(
            "SELECT o.id, o.predicate, CASE WHEN o.subject_id = ?1 THEN 'subject' ELSE 'object' END,
                    CASE WHEN o.subject_id = ?1 THEN coalesce(oe.display_value, o.object_value)
                         ELSE se.display_value END,
                    CASE WHEN o.subject_id = ?1 THEN o.object_id ELSE o.subject_id END,
                    o.observed_at, o.method, o.credibility, o.transformations, o.qualifiers,
                    o.source_id, s.name, s.reliability, o.run_id, o.raw_artifact_id
             FROM (SELECT id FROM observation WHERE subject_id = ?1
                   UNION SELECT id FROM observation WHERE object_id = ?1) m
             JOIN observation o ON o.id = m.id
             JOIN entity se ON se.id = o.subject_id
             LEFT JOIN entity oe ON oe.id = o.object_id
             LEFT JOIN source s ON s.id = o.source_id
             ORDER BY o.observed_at DESC
             LIMIT ?2",
        )?;
        let mut observations = stmt
            .query_map(params![entity_id, MAX_OBSERVATIONS + 1], |r| {
                Ok(ObservationView {
                    id: r.get(0)?,
                    predicate: r.get(1)?,
                    role: r.get(2)?,
                    counterpart: r.get(3)?,
                    counterpart_entity_id: r.get(4)?,
                    observed_at: r.get(5)?,
                    method: r.get(6)?,
                    credibility: r.get(7)?,
                    transformations: r.get(8)?,
                    qualifiers: r.get(9)?,
                    source_id: r.get(10)?,
                    source_name: r.get(11)?,
                    source_reliability: r.get(12)?,
                    run_id: r.get(13)?,
                    artifact_id: r.get(14)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let truncated = observations.len() > MAX_OBSERVATIONS as usize;
        observations.truncate(MAX_OBSERVATIONS as usize);

        Ok(EntityProvenance {
            entity,
            relationships,
            observations,
            truncated,
        })
    }

    pub(crate) fn artifact(&self, artifact_id: &str) -> Result<ArtifactView> {
        let row = self
            .conn
            .query_row(
                "SELECT id, source_id, fetched_at, request_summary, media_type, sha256, body_zstd
                 FROM raw_artifact WHERE id = ?1",
                [artifact_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| StoreError::Corrupt(format!("artefacto {artifact_id} inexistente")))?;
        let (id, source_id, fetched_at, request_summary, media_type, sha256, compressed) = row;
        let body = zstd::decode_all(compressed.as_slice())?;
        let size_bytes = u32::try_from(body.len()).unwrap_or(u32::MAX);

        let (content, binary, truncated) = match std::str::from_utf8(&body) {
            Ok(text) if !media_type.contains("dns-message") => {
                let truncated = text.len() > MAX_ARTIFACT_TEXT;
                let mut end = text.len().min(MAX_ARTIFACT_TEXT);
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                (text[..end].to_owned(), false, truncated)
            }
            _ => (
                hex_dump(&body[..body.len().min(MAX_ARTIFACT_HEX)]),
                true,
                body.len() > MAX_ARTIFACT_HEX,
            ),
        };
        Ok(ArtifactView {
            id,
            source_id,
            fetched_at,
            request_summary,
            media_type,
            sha256,
            size_bytes,
            content,
            binary,
            truncated,
        })
    }

    pub(crate) fn graph(&self, max_edges: u32) -> Result<GraphData> {
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.from_id, r.to_id, r.kind, r.status, r.confidence, r.first_seen,
                    r.last_seen,
                    (SELECT group_concat(name, ',') FROM (
                        SELECT DISTINCT s.name FROM relationship_support rs
                        JOIN observation o ON o.id = rs.observation_id
                        JOIN source s ON s.id = o.source_id
                        WHERE rs.relationship_id = r.id ORDER BY s.name)),
                    r.rule_id
             FROM relationship r
             WHERE r.status <> 'refuted' ORDER BY r.confidence DESC, r.id LIMIT ?1",
        )?;
        let mut edges = stmt
            .query_map([max_edges + 1], |r| {
                Ok(GraphEdge {
                    id: r.get(0)?,
                    source: r.get(1)?,
                    target: r.get(2)?,
                    kind: r.get(3)?,
                    status: r.get(4)?,
                    confidence: r.get(5)?,
                    first_seen: r.get(6)?,
                    last_seen: r.get(7)?,
                    sources: split_list(r.get(8)?),
                    rule_id: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let truncated = edges.len() > max_edges as usize;
        edges.truncate(max_edges as usize);

        let mut ids: BTreeSet<String> = edges
            .iter()
            .flat_map(|e| [e.source.clone(), e.target.clone()])
            .collect();
        // Entidades de entrada de las ejecuciones: aparecen aunque aún no tengan relaciones.
        let mut inputs = self.conn.prepare(
            "SELECT DISTINCT input_entity_id FROM collection_run WHERE input_entity_id IS NOT NULL",
        )?;
        for id in inputs.query_map([], |r| r.get::<_, String>(0))? {
            ids.insert(id?);
        }
        let registrars: BTreeSet<&str> = edges
            .iter()
            .filter(|e| e.kind == "registered_with")
            .map(|e| e.target.as_str())
            .collect();
        let authorities: BTreeSet<&str> = edges
            .iter()
            .filter(|e| e.kind == "issued_by")
            .map(|e| e.target.as_str())
            .collect();
        let support = self.entity_support()?;

        let mut lookup = self.conn.prepare(
            "SELECT kind, canonical_value, display_value, first_seen, last_seen
             FROM entity WHERE id = ?1",
        )?;
        let mut nodes = Vec::with_capacity(ids.len());
        for id in ids {
            let Some((kind, canonical, label, first_seen, last_seen)) = lookup
                .query_row([&id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .optional()?
            else {
                continue;
            };
            let role = match kind.as_str() {
                "domain" if is_subdomain(&canonical) => Some("subdomain"),
                "organization" if registrars.contains(id.as_str()) => Some("registrar"),
                "organization" if authorities.contains(id.as_str()) => {
                    Some("certificate_authority")
                }
                _ => None,
            };
            let (confidence, sources) = support
                .get(&id)
                .map(|s| (Some(s.confidence()), s.names.iter().cloned().collect()))
                .unwrap_or_default();
            nodes.push(GraphNode {
                key: entity_key(&kind, &canonical),
                id,
                kind,
                role: role.map(str::to_owned),
                label,
                first_seen,
                last_seen,
                confidence,
                sources,
            });
        }
        Ok(GraphData {
            nodes,
            edges,
            truncated,
        })
    }

    /// Fuentes que mencionan cada entidad (como sujeto u objeto) y su mejor credibilidad.
    fn entity_support(&self) -> Result<HashMap<String, EntitySupport>> {
        let mut stmt = self.conn.prepare(
            "SELECT m.entity_id, s.name, coalesce(nullif(s.independence_group, ''), s.id),
                    s.reliability, min(m.credibility)
             FROM (SELECT subject_id AS entity_id, source_id, credibility FROM observation
                   UNION ALL
                   SELECT object_id, source_id, credibility FROM observation
                   WHERE object_id IS NOT NULL) m
             JOIN source s ON s.id = m.source_id
             GROUP BY m.entity_id, m.source_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, u8>(4)?,
            ))
        })?;
        let mut support: HashMap<String, EntitySupport> = HashMap::new();
        for row in rows {
            let (entity, name, group, reliability, credibility) = row?;
            let confidence = observation_confidence(
                Reliability::parse(&reliability).unwrap_or(Reliability::F),
                Credibility::try_from(credibility).unwrap_or(Credibility::POSSIBLE),
            );
            let entry = support.entry(entity).or_default();
            entry.names.insert(name);
            let best = entry.best_per_group.entry(group).or_insert(0.0);
            *best = best.max(confidence);
        }
        Ok(support)
    }
}

#[derive(Default)]
struct EntitySupport {
    names: BTreeSet<String>,
    best_per_group: BTreeMap<String, f64>,
}

impl EntitySupport {
    /// Como en las relaciones: la mejor observación de cada grupo de independencia, combinadas
    /// con noisy-OR.
    fn confidence(&self) -> f64 {
        combine_independent(self.best_per_group.values().copied())
    }
}

fn read_entity(r: &rusqlite::Row<'_>) -> rusqlite::Result<EntitySummary> {
    Ok(EntitySummary {
        id: r.get(0)?,
        kind: r.get(1)?,
        value: r.get(2)?,
        first_seen: r.get(3)?,
        last_seen: r.get(4)?,
    })
}

pub(crate) fn split_list(value: Option<String>) -> Vec<String> {
    value
        .map(|v| v.split(',').map(str::to_owned).collect())
        .unwrap_or_default()
}

fn hex_dump(bytes: &[u8]) -> String {
    bytes
        .chunks(16)
        .enumerate()
        .map(|(i, chunk)| {
            let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
            let ascii: String = chunk
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            format!("{:08x}  {:<47}  {ascii}", i * 16, hex.join(" "))
        })
        .collect::<Vec<_>>()
        .join("\n")
}
