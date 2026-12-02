//! Datos de un informe: una instantánea de la investigación con su procedencia.
//!
//! El almacén solo reúne datos; el formato (JSON, HTML, PDF) lo decide `ghost-report`. Todo lo
//! que sale va con su fuente, fechas y confianza, y el anexo de evidencias lista el SHA-256 de
//! cada respuesta original guardada.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::file::InvestigationFile;
use crate::model::ChainStatus;
use crate::views::{count, split_list};

/// Versión del esquema JSON del informe. Cambia si cambia el significado de algún campo.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

const MAX_RELATIONSHIPS: usize = 3000;
const MAX_FACTS_PER_TARGET: usize = 300;
const MAX_EVIDENCE: usize = 2000;

/// Qué incluye el informe.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase", default)]
pub struct ReportOptions {
    /// Confianza mínima de las relaciones (0–1).
    pub min_confidence: f64,
    /// Incluir las relaciones refutadas por el analista (marcadas como tales).
    pub include_refuted: bool,
    /// Incluir las relaciones inferidas.
    pub include_inferred: bool,
    /// Notas del analista.
    pub include_notes: bool,
    /// Anexo con las respuestas originales (fuente, fecha, SHA-256).
    pub include_evidence: bool,
    /// Exposición en filtraciones (nombres de brechas por dirección).
    pub include_breaches: bool,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            min_confidence: 0.0,
            include_refuted: false,
            include_inferred: true,
            include_notes: true,
            include_evidence: true,
            include_breaches: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportData {
    pub schema: &'static str,
    pub schema_version: u32,
    pub investigation: ReportInvestigation,
    pub options: ReportOptions,
    pub stats: ReportStats,
    pub runs: Vec<ReportRun>,
    pub sources: Vec<ReportSource>,
    pub targets: Vec<ReportTarget>,
    pub relationships: Vec<ReportRelationship>,
    pub threats: Vec<ReportThreat>,
    pub decisions: Vec<ReportDecision>,
    pub notes: Vec<ReportNote>,
    pub evidence: Vec<ReportEvidence>,
    pub integrity: ReportIntegrity,
    pub truncated: ReportTruncation,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportInvestigation {
    pub id: String,
    pub name: String,
    pub objective: String,
    pub description: String,
    pub opsec_profile: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Count {
    pub key: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportStats {
    pub entities: u32,
    pub entities_by_kind: Vec<Count>,
    pub relationships: u32,
    pub relationships_by_status: Vec<Count>,
    pub observations: u32,
    pub artifacts: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportRun {
    pub module: String,
    pub input: String,
    pub input_kind: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: String,
    pub opsec_profile: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportSource {
    pub name: String,
    /// Clase OPSEC (`local`, `third_party_passive`, `target_indirect`, `target_direct`).
    pub class: String,
    /// Fiabilidad Admiralty (A–F).
    pub reliability: String,
    pub url: Option<String>,
    pub observations: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportFact {
    pub predicate: String,
    pub value: String,
    pub sources: Vec<String>,
    pub first_seen: String,
    pub last_seen: String,
    /// Visto en la consulta más reciente.
    pub current: bool,
}

/// Entidad investigada (entrada de alguna ejecución) con sus datos.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportTarget {
    pub kind: String,
    pub value: String,
    pub first_seen: String,
    pub last_seen: String,
    pub facts: Vec<ReportFact>,
    pub facts_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportRelationship {
    pub from: String,
    pub from_kind: String,
    pub kind: String,
    pub to: String,
    pub to_kind: String,
    pub status: String,
    pub confidence: f64,
    pub sources: Vec<String>,
    /// Regla, si es una inferencia.
    pub rule_id: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportVerdict {
    pub source: String,
    pub verdict: String,
    pub reason: Option<String>,
    pub seen: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportThreat {
    pub indicator: String,
    pub kind: String,
    pub verdicts: Vec<ReportVerdict>,
}

/// Decisión del analista sobre una relación (del historial).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportDecision {
    pub ts: String,
    pub subject: String,
    pub kind: String,
    pub object: String,
    pub from_status: String,
    pub to_status: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportNote {
    pub created_at: String,
    /// Entidad a la que se refiere (si no es de la investigación).
    pub target: Option<String>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportEvidence {
    pub source: String,
    pub fetched_at: String,
    pub request: String,
    pub media_type: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportIntegrity {
    /// `valid` o `broken`.
    pub status: String,
    pub entries: u32,
    /// Hash de la última entrada del historial (ancla de la cadena).
    pub last_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportTruncation {
    pub relationships: bool,
    pub evidence: bool,
}

/// Lo que incluirá el informe con unas opciones (para la vista previa).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ReportSummary {
    pub targets: u32,
    pub facts: u32,
    pub relationships: u32,
    pub runs: u32,
    pub sources: u32,
    pub threats: u32,
    pub decisions: u32,
    pub notes: u32,
    pub evidence: u32,
}

impl ReportData {
    pub fn summary(&self) -> ReportSummary {
        let n = |v: usize| u32::try_from(v).unwrap_or(u32::MAX);
        ReportSummary {
            targets: n(self.targets.len()),
            facts: n(self.targets.iter().map(|t| t.facts.len()).sum()),
            relationships: n(self.relationships.len()),
            runs: n(self.runs.len()),
            sources: n(self.sources.len()),
            threats: n(self.threats.len()),
            decisions: n(self.decisions.len()),
            notes: n(self.notes.len()),
            evidence: n(self.evidence.len()),
        }
    }
}

fn counts(conn: &rusqlite::Connection, sql: &str) -> Result<Vec<Count>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Count {
                key: r.get(0)?,
                count: count(r.get(1)?),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

impl InvestigationFile {
    /// Registra en el historial un informe exportado: formato, título y SHA-256 del archivo,
    /// para poder demostrar después qué se entregó.
    pub(crate) fn log_report(&mut self, format: &str, title: &str, sha256: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        crate::activity::append(
            &tx,
            &crate::time_fmt::now(),
            &crate::activity::NewActivity {
                actor: crate::activity::Actor::Analyst,
                action: ghost_core::ActivityAction::ReportExported,
                target_kind: Some("investigation"),
                target_id: None,
                details: serde_json::json!({ "title": title, "format": format, "sha256": sha256 }),
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn report_data(&self, options: &ReportOptions) -> Result<ReportData> {
        let meta = self.meta()?;
        let conn = &self.conn;
        let total =
            |sql: &str| -> Result<u32> { Ok(count(conn.query_row(sql, [], |r| r.get(0))?)) };

        let stats = ReportStats {
            entities: total("SELECT count(*) FROM entity")?,
            entities_by_kind: counts(
                conn,
                "SELECT kind, count(*) FROM entity GROUP BY kind ORDER BY count(*) DESC, kind",
            )?,
            relationships: total("SELECT count(*) FROM relationship")?,
            relationships_by_status: counts(
                conn,
                "SELECT status, count(*) FROM relationship GROUP BY status ORDER BY count(*) DESC",
            )?,
            observations: total("SELECT count(*) FROM observation")?,
            artifacts: total("SELECT count(*) FROM raw_artifact")?,
        };

        let mut stmt = conn.prepare(
            "SELECT r.module, coalesce(e.display_value, ''), coalesce(e.kind, ''), r.started_at,
                    r.finished_at, r.status, r.opsec_profile
             FROM collection_run r LEFT JOIN entity e ON e.id = r.input_entity_id
             ORDER BY r.started_at",
        )?;
        let runs = stmt
            .query_map([], |r| {
                Ok(ReportRun {
                    module: r.get(0)?,
                    input: r.get(1)?,
                    input_kind: r.get(2)?,
                    started_at: r.get(3)?,
                    finished_at: r.get(4)?,
                    status: r.get(5)?,
                    opsec_profile: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut stmt = conn.prepare(
            "SELECT s.name, s.class, s.reliability, s.url,
                    (SELECT count(*) FROM observation o WHERE o.source_id = s.id) AS n
             FROM source s ORDER BY n DESC, s.name",
        )?;
        let sources = stmt
            .query_map([], |r| {
                Ok(ReportSource {
                    name: r.get(0)?,
                    class: r.get(1)?,
                    reliability: r.get(2)?,
                    url: r.get::<_, Option<String>>(3)?.filter(|u| !u.is_empty()),
                    observations: count(r.get(4)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        // Entidades investigadas, en el orden en que se investigaron por primera vez.
        let mut stmt = conn.prepare(
            "SELECT e.id, e.kind, e.display_value, e.first_seen, e.last_seen
             FROM entity e
             JOIN (SELECT input_entity_id AS id, min(started_at) AS first FROM collection_run
                   WHERE input_entity_id IS NOT NULL GROUP BY input_entity_id) r ON r.id = e.id
             ORDER BY r.first",
        )?;
        let inputs = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        let mut targets = Vec::with_capacity(inputs.len());
        for (id, kind, value, first_seen, last_seen) in inputs {
            let mut facts: Vec<ReportFact> = self
                .facts(&id, "")?
                .into_iter()
                .filter(|f| f.object_entity_id.is_none())
                .filter(|f| options.include_breaches || !f.predicate.starts_with("breach."))
                .map(|f| ReportFact {
                    predicate: f.predicate,
                    value: f.value,
                    sources: f.sources,
                    first_seen: f.first_seen,
                    last_seen: f.last_seen,
                    current: f.current,
                })
                .collect();
            let facts_truncated = facts.len() > MAX_FACTS_PER_TARGET;
            facts.truncate(MAX_FACTS_PER_TARGET);
            targets.push(ReportTarget {
                kind,
                value,
                first_seen,
                last_seen,
                facts,
                facts_truncated,
            });
        }

        let mut stmt = conn.prepare(
            "SELECT f.display_value, f.kind, r.kind, t.display_value, t.kind, r.status,
                    r.confidence, r.rule_id, r.first_seen, r.last_seen,
                    (SELECT group_concat(name, ',') FROM (
                        SELECT DISTINCT s.name FROM relationship_support rs
                        JOIN observation o ON o.id = rs.observation_id
                        JOIN source s ON s.id = o.source_id
                        WHERE rs.relationship_id = r.id ORDER BY s.name))
             FROM relationship r
             JOIN entity f ON f.id = r.from_id
             JOIN entity t ON t.id = r.to_id
             WHERE r.confidence >= ?1
               AND (?2 OR r.status <> 'refuted')
               AND (?3 OR r.rule_id IS NULL OR r.status = 'analyst_verified')
               AND (?4 OR (r.kind NOT IN ('exposed_in', 'breach_of')))
             ORDER BY r.confidence DESC, f.canonical_value, r.kind
             LIMIT ?5",
        )?;
        let mut relationships = stmt
            .query_map(
                params![
                    options.min_confidence,
                    options.include_refuted,
                    options.include_inferred,
                    options.include_breaches,
                    i64::try_from(MAX_RELATIONSHIPS + 1).unwrap_or(i64::MAX)
                ],
                |r| {
                    Ok(ReportRelationship {
                        from: r.get(0)?,
                        from_kind: r.get(1)?,
                        kind: r.get(2)?,
                        to: r.get(3)?,
                        to_kind: r.get(4)?,
                        status: r.get(5)?,
                        confidence: r.get(6)?,
                        rule_id: r.get(7)?,
                        first_seen: r.get(8)?,
                        last_seen: r.get(9)?,
                        sources: split_list(r.get(10)?),
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let relationships_truncated = relationships.len() > MAX_RELATIONSHIPS;
        relationships.truncate(MAX_RELATIONSHIPS);

        // Veredicto más reciente de cada fuente para cada indicador.
        let mut stmt = conn.prepare(
            "SELECT e.display_value, e.kind, s.name, o.object_value,
                    json_extract(o.qualifiers, '$.reason'), max(o.observed_at)
             FROM observation o
             JOIN entity e ON e.id = o.subject_id
             JOIN source s ON s.id = o.source_id
             WHERE o.predicate = 'threat.verdict' AND o.object_value IS NOT NULL
             GROUP BY o.subject_id, o.source_id
             ORDER BY e.display_value, s.name",
        )?;
        let mut threats: BTreeMap<(String, String), Vec<ReportVerdict>> = BTreeMap::new();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                ReportVerdict {
                    source: r.get(2)?,
                    verdict: r.get(3)?,
                    reason: r.get::<_, Option<String>>(4)?,
                    seen: r.get(5)?,
                },
            ))
        })?;
        for row in rows {
            let (indicator, kind, verdict) = row?;
            threats.entry((indicator, kind)).or_default().push(verdict);
        }
        drop(stmt);
        let threats = threats
            .into_iter()
            .map(|((indicator, kind), verdicts)| ReportThreat {
                indicator,
                kind,
                verdicts,
            })
            .collect();

        let mut stmt = conn.prepare(
            "SELECT ts, details FROM activity_log
             WHERE action = 'relationship.status_changed' ORDER BY seq",
        )?;
        let decisions = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .filter_map(|row| {
                let (ts, details) = row.ok()?;
                let d: serde_json::Value = serde_json::from_str(&details).ok()?;
                let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
                // En el esquema v4 y anteriores se guardaba «origen → destino» en un solo campo.
                let (subject, object) = match d["relationship"].as_str() {
                    Some(legacy) if d["subject"].is_null() => {
                        let (a, b) = legacy.split_once(" → ").unwrap_or((legacy, ""));
                        (a.to_owned(), b.to_owned())
                    }
                    _ => (text(&d["subject"]), text(&d["object"])),
                };
                Some(ReportDecision {
                    ts,
                    subject,
                    kind: text(&d["kind"]),
                    object,
                    from_status: text(&d["status"]["from"]),
                    to_status: text(&d["status"]["to"]),
                    reason: d["reason"].as_str().map(str::to_owned),
                })
            })
            .collect();

        let notes = if options.include_notes {
            let mut stmt = conn.prepare(
                "SELECT n.created_at, e.display_value, n.body FROM note n
                 LEFT JOIN entity e ON n.target_kind = 'entity' AND e.id = n.target_id
                 ORDER BY n.created_at",
            )?;
            stmt.query_map([], |r| {
                Ok(ReportNote {
                    created_at: r.get(0)?,
                    target: r.get(1)?,
                    body: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            Vec::new()
        };

        let (evidence, evidence_truncated) = if options.include_evidence {
            let mut stmt = conn.prepare(
                "SELECT s.name, a.fetched_at, a.request_summary, a.media_type, a.sha256
                 FROM raw_artifact a JOIN source s ON s.id = a.source_id
                 ORDER BY a.fetched_at LIMIT ?1",
            )?;
            let mut rows = stmt
                .query_map([i64::try_from(MAX_EVIDENCE + 1).unwrap_or(i64::MAX)], |r| {
                    Ok(ReportEvidence {
                        source: r.get(0)?,
                        fetched_at: r.get(1)?,
                        request: r.get(2)?,
                        media_type: r.get(3)?,
                        sha256: r.get(4)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let truncated = rows.len() > MAX_EVIDENCE;
            rows.truncate(MAX_EVIDENCE);
            (rows, truncated)
        } else {
            (Vec::new(), false)
        };

        let (status, entries) = match self.verify_activity()? {
            ChainStatus::Valid { entries } => ("valid", entries),
            ChainStatus::Broken { seq, .. } => ("broken", seq),
        };
        let last_hash = conn
            .query_row(
                "SELECT hash FROM activity_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;

        Ok(ReportData {
            schema: "gh0st-report",
            schema_version: REPORT_SCHEMA_VERSION,
            investigation: ReportInvestigation {
                id: meta.id.to_string(),
                name: meta.name,
                objective: meta.objective,
                description: meta.description,
                opsec_profile: meta.opsec_profile.as_str().to_owned(),
                created_at: meta.created_at,
                updated_at: meta.updated_at,
            },
            options: *options,
            stats,
            runs,
            sources,
            targets,
            relationships,
            threats,
            decisions,
            notes,
            evidence,
            integrity: ReportIntegrity {
                status: status.to_owned(),
                entries,
                last_hash,
            },
            truncated: ReportTruncation {
                relationships: relationships_truncated,
                evidence: evidence_truncated,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use ghost_core::provenance::{
        ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
        SourceInfo, SourceOutcome,
    };
    use ghost_core::{EntityRef, NewInvestigation, OpsecProfile, SourceClass};
    use serde_json::json;

    use super::*;
    use crate::{RunStatus, Workspace};

    const DNS: SourceInfo = SourceInfo {
        id: "dns",
        name: "DNS",
        class: SourceClass::TargetIndirect,
        reliability: Reliability::B,
        independence_group: "dns",
        url: "",
    };

    fn obs(
        subject: EntityRef,
        predicate: Predicate,
        object: ObservationObject,
    ) -> ObservationDraft {
        ObservationDraft {
            subject,
            predicate,
            object,
            observed_at: "2026-12-01T10:00:00.000Z".into(),
            method: "test",
            credibility: Credibility::PROBABLE,
            transformations: vec![],
            qualifiers: json!({}),
            artifact: Some(0),
        }
    }

    #[test]
    fn report_data_has_provenance_and_respects_options() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let id = ws
            .create(&NewInvestigation {
                name: "ACME".into(),
                objective: "Mapear".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Standard,
            })
            .unwrap()
            .id;
        let domain = EntityRef::domain("example.com").unwrap();
        let ip = EntityRef::ip("192.0.2.1").unwrap();
        let email = EntityRef::email("ana@example.com").unwrap();
        let breach = EntityRef::breach("adobe", Some("Adobe")).unwrap();
        let run = ws.begin_run(id, "domain", &domain, &json!({})).unwrap();
        ws.ingest(
            id,
            run,
            &SourceOutcome {
                source: DNS,
                artifacts: vec![ArtifactDraft {
                    fetched_at: "2026-12-01T10:00:00.000Z".into(),
                    request_summary: "A example.com".into(),
                    media_type: "application/dns-message".into(),
                    body: b"respuesta".to_vec(),
                }],
                observations: vec![
                    obs(
                        domain.clone(),
                        Predicate::DNS_A,
                        ObservationObject::Entity(ip),
                    ),
                    obs(
                        domain.clone(),
                        Predicate::DNS_TXT,
                        ObservationObject::Literal("v=spf1 -all".into()),
                    ),
                    obs(
                        email,
                        Predicate::new("breach.exposed_in", Some("exposed_in")),
                        ObservationObject::Entity(breach),
                    ),
                ],
                warnings: vec![],
                notes: vec![],
            },
        )
        .unwrap();
        ws.finish_run(id, run, RunStatus::Ok, &json!({})).unwrap();
        ws.add_note(id, "Revisar el SPF").unwrap();

        let data = ws.report_data(id, &ReportOptions::default()).unwrap();
        assert_eq!(data.schema_version, REPORT_SCHEMA_VERSION);
        assert_eq!(data.runs.len(), 1);
        assert_eq!(data.sources[0].name, "DNS");
        assert_eq!(data.sources[0].observations, 3);
        let target = &data.targets[0];
        assert_eq!(target.value, "example.com");
        // Solo hechos literales: las relaciones van en su propia sección.
        assert_eq!(target.facts.len(), 1);
        assert_eq!(target.facts[0].value, "v=spf1 -all");
        // Las filtraciones quedan fuera por defecto.
        assert_eq!(data.relationships.len(), 1);
        assert_eq!(data.relationships[0].kind, "resolves_to");
        assert_eq!(data.relationships[0].sources, ["DNS"]);
        assert_eq!(data.notes[0].body, "Revisar el SPF");
        assert_eq!(data.evidence.len(), 1);
        assert_eq!(data.evidence[0].sha256.len(), 64);
        assert_eq!(data.integrity.status, "valid");

        let with_breaches = ws
            .report_data(
                id,
                &ReportOptions {
                    include_breaches: true,
                    include_notes: false,
                    include_evidence: false,
                    min_confidence: 0.0,
                    ..ReportOptions::default()
                },
            )
            .unwrap();
        assert_eq!(with_breaches.relationships.len(), 2);
        assert!(with_breaches.notes.is_empty() && with_breaches.evidence.is_empty());
        let strict = ws
            .report_data(
                id,
                &ReportOptions {
                    min_confidence: 0.99,
                    ..ReportOptions::default()
                },
            )
            .unwrap();
        assert!(strict.relationships.is_empty());
        assert_eq!(data.summary().relationships, 1);

        ws.log_report(id, "pdf", "Informe", &"ab".repeat(32))
            .unwrap();
        let last = &ws.activity(id, None, 1).unwrap()[0];
        assert_eq!(last.action, "report.exported");
        assert!(last.details.contains("\"format\":\"pdf\""));
    }
}
