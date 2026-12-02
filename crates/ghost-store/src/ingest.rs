//! Escritura de procedencia: ejecuciones, artefactos, observaciones, entidades y relaciones.
//!
//! Todo resultado de una fuente se guarda en una sola transacción: o entra completo con su
//! procedencia, o no entra.

use std::collections::{BTreeMap, BTreeSet};

use ghost_core::provenance::{
    Credibility, ObservationObject, RelationshipStatus, Reliability, SourceOutcome,
    combine_independent, observation_confidence,
};
use ghost_core::{ActivityAction, EntityRef, OpsecProfile};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::activity::{self, Actor, NewActivity};
use crate::error::{Result, StoreError};
use crate::file::InvestigationFile;
use crate::time_fmt;

const ZSTD_LEVEL: i32 = 3;

/// Estado final de una ejecución.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Ok,
    /// Alguna fuente falló o devolvió resultados incompletos.
    Partial,
    Error,
    Cancelled,
}

impl RunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Partial => "partial",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct IngestStats {
    pub observations: u32,
    pub new_entities: u32,
    pub relationships: u32,
}

impl InvestigationFile {
    pub(crate) fn opsec_profile(&self) -> Result<OpsecProfile> {
        Ok(self.meta()?.opsec_profile)
    }

    /// Registra el inicio de una ejecución y su entidad de entrada.
    pub(crate) fn begin_run(
        &mut self,
        module: &str,
        input: &EntityRef,
        params: &serde_json::Value,
    ) -> Result<Uuid> {
        let now = time_fmt::now();
        let run = Uuid::now_v7();
        let profile = self.opsec_profile()?;
        let tx = self.conn.transaction()?;
        let (input_id, _) = upsert_entity(&tx, input, &now)?;
        tx.execute(
            "INSERT INTO collection_run (id, module, input_entity_id, params, opsec_profile, started_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'running')",
            params![run.to_string(), module, input_id, params.to_string(), profile.as_str(), now],
        )?;
        tx.commit()?;
        Ok(run)
    }

    pub(crate) fn ingest(&mut self, run: Uuid, outcome: &SourceOutcome) -> Result<IngestStats> {
        let run_id = run.to_string();
        let tx = self.conn.transaction()?;
        let source = &outcome.source;
        tx.execute(
            "INSERT INTO source (id, name, class, reliability, url, independence_group)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (id) DO UPDATE SET name = excluded.name, class = excluded.class,
                 reliability = excluded.reliability, url = excluded.url,
                 independence_group = excluded.independence_group",
            params![
                source.id,
                source.name,
                source_class_code(source.class),
                source.reliability.as_str(),
                source.url,
                source.independence_group
            ],
        )?;

        let mut artifact_ids = Vec::with_capacity(outcome.artifacts.len());
        for artifact in &outcome.artifacts {
            let id = Uuid::now_v7().to_string();
            let sha256 = hex::encode(Sha256::digest(&artifact.body));
            let compressed = zstd::encode_all(artifact.body.as_slice(), ZSTD_LEVEL)?;
            tx.execute(
                "INSERT INTO raw_artifact (id, run_id, source_id, fetched_at, request_summary, media_type, sha256, body_zstd)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id,
                    run_id,
                    source.id,
                    artifact.fetched_at,
                    artifact.request_summary,
                    artifact.media_type,
                    sha256,
                    compressed
                ],
            )?;
            artifact_ids.push(id);
        }

        let mut stats = IngestStats::default();
        let mut touched = BTreeSet::new();
        for obs in &outcome.observations {
            let (subject_id, new_subject) = upsert_entity(&tx, &obs.subject, &obs.observed_at)?;
            let (object_id, object_value, new_object) = match &obs.object {
                ObservationObject::Entity(entity) => {
                    let (id, new) = upsert_entity(&tx, entity, &obs.observed_at)?;
                    (Some(id), None, new)
                }
                ObservationObject::Literal(value) => (None, Some(value.as_str()), false),
            };
            stats.new_entities += u32::from(new_subject) + u32::from(new_object);

            let artifact_id = obs
                .artifact
                .map(|i| {
                    artifact_ids.get(i).cloned().ok_or_else(|| {
                        StoreError::Corrupt(format!(
                            "la observación referencia el artefacto inexistente {i}"
                        ))
                    })
                })
                .transpose()?;
            let observation_id = Uuid::now_v7().to_string();
            let transformations = serde_json::to_string(&obs.transformations)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?;
            tx.prepare_cached(
                "INSERT INTO observation (id, run_id, raw_artifact_id, subject_id, predicate, object_id,
                     object_value, observed_at, method, transformations, credibility, source_id, qualifiers)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?
            .execute(params![
                    observation_id,
                    run_id,
                    artifact_id,
                    subject_id,
                    obs.predicate.as_str(),
                    object_id,
                    object_value,
                    obs.observed_at,
                    obs.method,
                    transformations,
                    obs.credibility.value(),
                    source.id,
                    obs.qualifiers.to_string()
                ])?;
            stats.observations += 1;

            if let (Some(kind), Some(object_id)) = (obs.predicate.relationship_kind(), &object_id) {
                let relationship_id =
                    upsert_relationship(&tx, &subject_id, object_id, kind, &obs.observed_at)?;
                tx.prepare_cached(
                    "INSERT OR IGNORE INTO relationship_support (relationship_id, observation_id) VALUES (?1, ?2)",
                )?
                .execute(params![relationship_id, observation_id])?;
                touched.insert(relationship_id);
            }
        }

        for relationship in &touched {
            recompute_relationship(&tx, relationship)?;
        }
        stats.relationships = u32::try_from(touched.len()).unwrap_or(u32::MAX);
        tx.commit()?;
        Ok(stats)
    }

    /// Cierra como canceladas las ejecuciones que quedaron «en curso» (la aplicación se cerró
    /// durante la tarea) y lo deja en el historial. Lo guardado hasta entonces se conserva.
    pub(crate) fn recover_interrupted_runs(&mut self) -> Result<u32> {
        let now = time_fmt::now();
        let tx = self.conn.transaction()?;
        let runs: Vec<(String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT r.id, r.module, coalesce(e.display_value, '') FROM collection_run r
                 LEFT JOIN entity e ON e.id = r.input_entity_id
                 WHERE r.status = 'running' ORDER BY r.started_at",
            )?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        for (run_id, module, input) in &runs {
            tx.execute(
                "UPDATE collection_run SET status = 'cancelled', finished_at = ?2,
                     error_detail = '{\"interrupted\":true}'
                 WHERE id = ?1",
                params![run_id, now],
            )?;
            activity::append(
                &tx,
                &now,
                &NewActivity {
                    actor: Actor::System,
                    action: ActivityAction::CollectionInterrupted,
                    target_kind: Some("collection_run"),
                    target_id: Some(run_id),
                    details: serde_json::json!({ "module": module, "input": input }),
                },
            )?;
        }
        tx.commit()?;
        Ok(u32::try_from(runs.len()).unwrap_or(u32::MAX))
    }

    /// Cierra la ejecución y la registra en el historial de actividad.
    pub(crate) fn finish_run(
        &mut self,
        run: Uuid,
        status: RunStatus,
        summary: &serde_json::Value,
    ) -> Result<()> {
        let now = time_fmt::now();
        let run_id = run.to_string();
        let tx = self.conn.transaction()?;
        let input: Option<(String, String)> = tx
            .query_row(
                "SELECT r.module, coalesce(e.display_value, '') FROM collection_run r
                 LEFT JOIN entity e ON e.id = r.input_entity_id WHERE r.id = ?1",
                [&run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (module, input) =
            input.ok_or_else(|| StoreError::Corrupt(format!("ejecución {run_id} inexistente")))?;
        tx.execute(
            "UPDATE collection_run SET status = ?2, finished_at = ?3, error_detail = ?4 WHERE id = ?1",
            params![run_id, status.as_str(), now, summary.to_string()],
        )?;
        activity::append(
            &tx,
            &now,
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::CollectionRun,
                target_kind: Some("collection_run"),
                target_id: Some(&run_id),
                details: serde_json::json!({ "module": module, "input": input, "status": status.as_str() }),
            },
        )?;
        // Lo recolectado puede sostener (o dejar de sostener) inferencias.
        crate::inference::infer_and_log(&tx)?;
        tx.commit()?;
        Ok(())
    }
}

pub(crate) const fn source_class_code(class: ghost_core::SourceClass) -> &'static str {
    match class {
        ghost_core::SourceClass::Local => "local",
        ghost_core::SourceClass::ThirdPartyPassive => "third_party_passive",
        ghost_core::SourceClass::TargetIndirect => "target_indirect",
        ghost_core::SourceClass::TargetDirect => "target_direct",
    }
}

/// Inserta la entidad o amplía su ventana de observación. Devuelve `(id, nueva)`.
fn upsert_entity(
    tx: &Transaction<'_>,
    entity: &EntityRef,
    seen_at: &str,
) -> Result<(String, bool)> {
    let candidate = Uuid::now_v7().to_string();
    let id: String = tx
        .prepare_cached(
            "INSERT INTO entity (id, kind, canonical_value, display_value, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5)
         ON CONFLICT (kind, canonical_value) DO UPDATE SET
             first_seen = min(first_seen, excluded.first_seen),
             last_seen = max(last_seen, excluded.last_seen)
         RETURNING id",
        )?
        .query_row(
            params![
                candidate,
                entity.kind().as_str(),
                entity.canonical(),
                entity.display(),
                seen_at
            ],
            |r| r.get(0),
        )?;
    let new = id == candidate;
    Ok((id, new))
}

fn upsert_relationship(
    tx: &Transaction<'_>,
    from: &str,
    to: &str,
    kind: &str,
    seen_at: &str,
) -> Result<String> {
    let candidate = Uuid::now_v7().to_string();
    Ok(tx.prepare_cached(
        "INSERT INTO relationship (id, from_id, to_id, kind, status, confidence, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, 'observed', 0.0, ?5, ?5)
         ON CONFLICT (from_id, to_id, kind) DO UPDATE SET
             first_seen = min(first_seen, excluded.first_seen),
             last_seen = max(last_seen, excluded.last_seen)
         RETURNING id",
    )?
    .query_row(params![candidate, from, to, kind, seen_at], |r| r.get(0))?)
}

/// Confianza y estado a partir de todas las observaciones que sostienen la relación.
///
/// Por cada grupo de independencia se toma la observación más fuerte; los grupos se combinan
/// con noisy-OR. Dos o más grupos distintos = corroborada. Las decisiones del analista
/// (verificada, en disputa, refutada) se respetan.
pub(crate) fn recompute_relationship(tx: &Transaction<'_>, relationship: &str) -> Result<()> {
    let mut stmt = tx.prepare_cached(
        "SELECT coalesce(s.independence_group, s.id, ''), coalesce(s.reliability, 'F'), o.credibility
         FROM relationship_support rs
         JOIN observation o ON o.id = rs.observation_id
         LEFT JOIN source s ON s.id = o.source_id
         WHERE rs.relationship_id = ?1",
    )?;
    let rows = stmt.query_map([relationship], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, u8>(2)?,
        ))
    })?;
    let mut best_per_group: BTreeMap<String, f64> = BTreeMap::new();
    for row in rows {
        let (group, reliability, credibility) = row?;
        let reliability = Reliability::parse(&reliability).unwrap_or(Reliability::F);
        let credibility = Credibility::try_from(credibility).unwrap_or(Credibility::POSSIBLE);
        let confidence = observation_confidence(reliability, credibility);
        let entry = best_per_group.entry(group).or_insert(0.0);
        *entry = entry.max(confidence);
    }
    drop(stmt);

    let confidence = combine_independent(best_per_group.values().copied());
    let current: String = tx
        .prepare_cached("SELECT status FROM relationship WHERE id = ?1")?
        .query_row([relationship], |r| r.get(0))?;
    let current = RelationshipStatus::parse(&current).unwrap_or(RelationshipStatus::Observed);
    let status = if current.is_analyst_decision() {
        current
    } else if best_per_group.len() >= 2 {
        RelationshipStatus::Corroborated
    } else {
        RelationshipStatus::Observed
    };
    tx.prepare_cached("UPDATE relationship SET status = ?2, confidence = ?3 WHERE id = ?1")?
        .execute(params![relationship, status.as_str(), confidence])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use ghost_core::provenance::{ArtifactDraft, ObservationDraft, Predicate, SourceInfo};
    use ghost_core::{EntityRef, NewInvestigation, OpsecProfile, SourceClass};
    use serde_json::json;

    use super::*;
    use crate::Workspace;

    const DNS: SourceInfo = SourceInfo {
        id: "dns",
        name: "DNS",
        class: SourceClass::TargetIndirect,
        reliability: Reliability::B,
        independence_group: "dns",
        url: "",
    };
    const RDAP: SourceInfo = SourceInfo {
        id: "rdap",
        name: "RDAP",
        reliability: Reliability::A,
        independence_group: "registry",
        ..DNS
    };
    const CT_A: SourceInfo = SourceInfo {
        id: "ct-a",
        name: "CT A",
        independence_group: "ct",
        ..DNS
    };
    const CT_B: SourceInfo = SourceInfo {
        id: "ct-b",
        name: "CT B",
        independence_group: "ct",
        ..DNS
    };

    fn domain(name: &str) -> EntityRef {
        EntityRef::domain(name).unwrap()
    }

    fn outcome(
        source: SourceInfo,
        observations: Vec<(EntityRef, Predicate, ObservationObject)>,
    ) -> SourceOutcome {
        SourceOutcome {
            source,
            artifacts: vec![ArtifactDraft {
                fetched_at: "2026-12-01T10:00:00.000Z".into(),
                request_summary: format!("GET {}", source.id),
                media_type: "application/json".into(),
                body: br#"{"ok":true}"#.to_vec(),
            }],
            observations: observations
                .into_iter()
                .map(|(subject, predicate, object)| ObservationDraft {
                    subject,
                    predicate,
                    object,
                    observed_at: "2026-12-01T10:00:00.000Z".into(),
                    method: "test",
                    credibility: Credibility::PROBABLE,
                    transformations: vec!["name-normalize"],
                    qualifiers: json!({ "ttl": 300 }),
                    artifact: Some(0),
                })
                .collect(),
            warnings: vec![],
            notes: vec![],
        }
    }

    fn setup() -> (
        tempfile::TempDir,
        Workspace,
        ghost_core::InvestigationId,
        Uuid,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let id = ws
            .create(&NewInvestigation {
                name: "ACME".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Standard,
            })
            .unwrap()
            .id;
        let run = ws
            .begin_run(id, "domain", &domain("example.com"), &json!({}))
            .unwrap();
        (dir, ws, id, run)
    }

    #[test]
    fn runs_left_running_are_closed_on_the_next_session() {
        let dir = tempfile::tempdir().unwrap();
        let id = {
            let ws = Workspace::open(dir.path(), "test").unwrap();
            let id = ws
                .create(&NewInvestigation {
                    name: "ACME".into(),
                    objective: "Test".into(),
                    description: String::new(),
                    opsec_profile: OpsecProfile::Standard,
                })
                .unwrap()
                .id;
            // La aplicación «se cierra» con la tarea a medias.
            ws.begin_run(id, "domain", &domain("example.com"), &json!({}))
                .unwrap();
            id
        };
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let run = ws
            .begin_run(id, "domain", &domain("example.org"), &json!({}))
            .unwrap();
        let old = ws.domain_view(id, "example.com").unwrap();
        assert_eq!(old.runs[0].status, "cancelled");
        // La tarea de esta sesión no se toca.
        let new = ws.domain_view(id, "example.org").unwrap();
        assert_eq!(new.runs[0].status, "running");
        ws.finish_run(id, run, RunStatus::Ok, &json!({})).unwrap();
        let actions: Vec<String> = ws
            .activity(id, None, 10)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert!(actions.contains(&"collection.interrupted".to_owned()));
        assert!(matches!(
            ws.verify_activity(id).unwrap(),
            crate::model::ChainStatus::Valid { .. }
        ));
    }

    #[test]
    fn independent_sources_corroborate_a_relationship() {
        let (_dir, ws, id, run) = setup();
        let ns = ObservationObject::Entity(domain("ns1.example.net"));
        let stats = ws
            .ingest(
                id,
                run,
                &outcome(
                    DNS,
                    vec![(domain("example.com"), Predicate::DNS_NS, ns.clone())],
                ),
            )
            .unwrap();
        assert_eq!(
            stats,
            IngestStats {
                observations: 1,
                new_entities: 1,
                relationships: 1
            }
        );
        ws.ingest(
            id,
            run,
            &outcome(
                RDAP,
                vec![(
                    domain("example.com"),
                    Predicate::REGISTRATION_NAMESERVER,
                    ns,
                )],
            ),
        )
        .unwrap();

        let view = ws.domain_view(id, "example.com").unwrap();
        let fact = view.dns.iter().find(|f| f.predicate == "dns.ns").unwrap();
        assert_eq!(fact.status.as_deref(), Some("corroborated"));
        assert!(fact.current);
        let single = observation_confidence(Reliability::A, Credibility::PROBABLE);
        assert!(fact.confidence.unwrap() > single);
    }

    #[test]
    fn same_group_sources_do_not_corroborate() {
        let (_dir, ws, id, run) = setup();
        let parent = ObservationObject::Entity(domain("example.com"));
        let obs = vec![(
            domain("www.example.com"),
            Predicate::CT_SUBDOMAIN_OF,
            parent,
        )];
        ws.ingest(id, run, &outcome(CT_A, obs.clone())).unwrap();
        ws.ingest(id, run, &outcome(CT_B, obs)).unwrap();

        let view = ws.domain_view(id, "example.com").unwrap();
        assert_eq!(view.subdomains.len(), 1);
        assert_eq!(view.subdomains[0].status.as_deref(), Some("observed"));
        assert_eq!(view.subdomains[0].sources.len(), 2);
    }

    #[test]
    fn entities_are_deduplicated_and_provenance_is_complete() {
        let (_dir, ws, id, run) = setup();
        let ip = || ObservationObject::Entity(EntityRef::ip("192.0.2.1").unwrap());
        let stats = ws
            .ingest(
                id,
                run,
                &outcome(
                    DNS,
                    vec![
                        (domain("example.com"), Predicate::DNS_A, ip()),
                        (domain("WWW.example.com"), Predicate::DNS_A, ip()),
                    ],
                ),
            )
            .unwrap();
        // example.com ya existía (entrada de la ejecución); la IP se crea una sola vez.
        assert_eq!(stats.new_entities, 2);

        let view = ws.domain_view(id, "example.com").unwrap();
        let entity_id = view.dns[0].object_entity_id.clone().unwrap();
        let provenance = ws.entity_provenance(id, &entity_id).unwrap();
        assert_eq!(provenance.entity.value, "192.0.2.1");
        assert_eq!(provenance.relationships.len(), 2);
        let obs = &provenance.observations[0];
        assert_eq!(obs.role, "object");
        assert_eq!(obs.source_name.as_deref(), Some("DNS"));

        let artifact = ws
            .artifact(id, obs.artifact_id.as_deref().unwrap())
            .unwrap();
        assert_eq!(artifact.content, r#"{"ok":true}"#);
        assert_eq!(artifact.sha256.len(), 64);
        assert!(!artifact.binary);
    }

    #[test]
    fn finished_runs_are_listed_and_audited() {
        let (_dir, ws, id, run) = setup();
        ws.finish_run(id, run, RunStatus::Partial, &json!({ "rdap": "error" }))
            .unwrap();
        let view = ws.domain_view(id, "example.com").unwrap();
        assert_eq!(view.runs.len(), 1);
        assert_eq!(view.runs[0].status, "partial");
        assert_eq!(
            ws.activity(id, None, 1).unwrap()[0].action,
            "collection.run"
        );
        assert_eq!(
            ws.investigated(id, "domain").unwrap()[0].value,
            "example.com"
        );
    }

    #[test]
    fn graph_contains_entities_and_relationships() {
        let (_dir, ws, id, run) = setup();
        let ip = ObservationObject::Entity(EntityRef::ip("192.0.2.1").unwrap());
        ws.ingest(
            id,
            run,
            &outcome(DNS, vec![(domain("example.com"), Predicate::DNS_A, ip)]),
        )
        .unwrap();
        let graph = ws.graph(id, 100).unwrap();
        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].kind, "resolves_to");
        assert!(!graph.truncated);
        // Cada arista y cada nodo llevan fuente, fechas y confianza.
        let edge = &graph.edges[0];
        assert_eq!(edge.sources, ["DNS"]);
        assert_eq!(edge.first_seen, "2026-12-01T10:00:00.000Z");
        let ip = graph.nodes.iter().find(|n| n.kind == "ip").unwrap();
        assert_eq!(ip.key, "ip:192.0.2.1");
        assert_eq!(ip.sources, ["DNS"]);
        let expected = observation_confidence(Reliability::B, Credibility::PROBABLE);
        assert!((ip.confidence.unwrap() - expected).abs() < 1e-9);
        assert!(!ip.first_seen.is_empty() && !ip.last_seen.is_empty());
    }

    #[test]
    fn graph_merges_entities_from_different_modules_and_marks_roles() {
        let (_dir, ws, id, run) = setup();
        let parent = ObservationObject::Entity(domain("example.com"));
        let ip = || ObservationObject::Entity(EntityRef::ip("192.0.2.1").unwrap());
        // Un predicado declarado por un módulo nuevo, sin tocar ghost-core ni el almacenamiento.
        const HOSTS: Predicate = Predicate::new("test.hosted_on", Some("hosted_on"));
        ws.ingest(
            id,
            run,
            &outcome(
                CT_A,
                vec![(
                    domain("www.example.com"),
                    Predicate::CT_SUBDOMAIN_OF,
                    parent,
                )],
            ),
        )
        .unwrap();
        ws.ingest(
            id,
            run,
            &outcome(
                DNS,
                vec![(domain("WWW.Example.com"), Predicate::DNS_A, ip())],
            ),
        )
        .unwrap();
        ws.ingest(
            id,
            run,
            &outcome(RDAP, vec![(domain("www.example.com."), HOSTS, ip())]),
        )
        .unwrap();

        let graph = ws.graph(id, 100).unwrap();
        let www: Vec<_> = graph
            .nodes
            .iter()
            .filter(|n| n.key == "domain:www.example.com")
            .collect();
        assert_eq!(www.len(), 1, "misma entidad desde tres módulos = un nodo");
        assert_eq!(www[0].role.as_deref(), Some("subdomain"));
        assert_eq!(www[0].sources, ["CT A", "DNS", "RDAP"]);
        let apex = graph
            .nodes
            .iter()
            .find(|n| n.key == "domain:example.com")
            .unwrap();
        assert_eq!(apex.role, None);
        assert!(graph.edges.iter().any(|e| e.kind == "hosted_on"));
    }

    #[test]
    fn literal_observations_do_not_create_relationships() {
        let (_dir, ws, id, run) = setup();
        let txt = ObservationObject::Literal("v=spf1 -all".into());
        let stats = ws
            .ingest(
                id,
                run,
                &outcome(DNS, vec![(domain("example.com"), Predicate::DNS_TXT, txt)]),
            )
            .unwrap();
        assert_eq!(stats.relationships, 0);
        let view = ws.domain_view(id, "example.com").unwrap();
        assert_eq!(view.dns[0].value, "v=spf1 -all");
        assert_eq!(view.dns[0].status, None);
    }

    #[test]
    fn network_settings_round_trip() {
        use ghost_core::settings::{DohProvider, NetworkSettings};
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        assert_eq!(ws.network_settings().unwrap(), NetworkSettings::default());
        let custom = NetworkSettings {
            doh_provider: DohProvider::Quad9,
            proxy_url: Some("socks5h://127.0.0.1:9050".into()),
        };
        ws.set_network_settings(&custom).unwrap();
        assert_eq!(ws.network_settings().unwrap(), custom);
    }
}
