//! Vistas de lectura del módulo Threat Intelligence.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::error::{Result, StoreError};
use crate::file::InvestigationFile;
use crate::views::{EntitySummary, FactView, RelationshipView, RunView, split_list};

/// Indicador de la investigación que se puede consultar (IP, dominio, archivo o hash).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ThreatListItem {
    pub entity_id: String,
    /// `ip`, `domain`, `document` o `indicator` (MD5/SHA-1).
    pub kind: String,
    pub value: String,
    /// Forma canónica: lo que se envía al módulo para consultarlo.
    pub canonical: String,
    /// Última consulta de reputación.
    pub last_run_at: Option<String>,
    /// Veredicto más reciente de cada fuente (`malicious`, `suspicious`, `low`, `benign`,
    /// `no_reports`).
    pub verdicts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ThreatView {
    pub indicator: EntitySummary,
    pub canonical: String,
    /// Todos los hechos `threat.*` (veredictos, detecciones, pulsos, puertos…).
    pub facts: Vec<FactView>,
    /// Sus relaciones (familias de malware, archivo al que corresponde un hash, resoluciones
    /// DNS…).
    pub relationships: Vec<RelationshipView>,
    pub runs: Vec<RunView>,
}

impl InvestigationFile {
    pub(crate) fn threat_targets(&self) -> Result<Vec<ThreatListItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.kind, e.display_value, e.canonical_value,
                    (SELECT max(r.started_at) FROM collection_run r
                      WHERE r.input_entity_id = e.id AND r.module = 'threat') AS last_run,
                    (SELECT group_concat(o.object_value) FROM observation o
                      WHERE o.subject_id = e.id AND o.predicate = 'threat.verdict'
                        AND o.observed_at = (SELECT max(o2.observed_at) FROM observation o2
                              WHERE o2.subject_id = e.id AND o2.predicate = 'threat.verdict'
                                AND o2.source_id = o.source_id)),
                    CASE e.kind WHEN 'ip' THEN 0 WHEN 'domain' THEN 1 WHEN 'document' THEN 2
                                ELSE 3 END AS kind_order
             FROM entity e WHERE e.kind IN ('ip', 'domain', 'document', 'indicator')
             ORDER BY last_run IS NULL, last_run DESC, kind_order, e.canonical_value
             LIMIT 2000",
        )?;
        let rows = stmt.query_map([], |r| {
            let mut verdicts = split_list(r.get::<_, Option<String>>(5)?);
            verdicts.sort();
            verdicts.dedup();
            Ok(ThreatListItem {
                entity_id: r.get(0)?,
                kind: r.get(1)?,
                value: r.get(2)?,
                canonical: r.get(3)?,
                last_run_at: r.get(4)?,
                verdicts,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// SHA-256 del archivo analizado con ese hash (`file.md5`, `file.sha1` o `file.sha256`).
    pub(crate) fn document_by_hash(&self, predicate: &str, hex: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT e.canonical_value FROM observation o JOIN entity e ON e.id = o.subject_id
                 WHERE o.predicate = ?1 AND lower(o.object_value) = lower(?2)
                   AND e.kind = 'document'
                 LIMIT 1",
                params![predicate, hex],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub(crate) fn threat_view(&self, entity_id: &str) -> Result<ThreatView> {
        let (indicator, canonical) = self
            .conn
            .query_row(
                "SELECT id, kind, display_value, first_seen, last_seen, canonical_value FROM entity
                 WHERE id = ?1 AND kind IN ('ip', 'domain', 'document', 'indicator')",
                [entity_id],
                |r| {
                    Ok((
                        EntitySummary {
                            id: r.get(0)?,
                            kind: r.get(1)?,
                            value: r.get(2)?,
                            first_seen: r.get(3)?,
                            last_seen: r.get(4)?,
                        },
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| StoreError::EntityNotFound(entity_id.to_owned()))?;
        Ok(ThreatView {
            facts: self.facts(entity_id, "threat.")?,
            relationships: self.relationships_of(entity_id)?,
            runs: self
                .runs_for(entity_id)?
                .into_iter()
                .filter(|r| r.module == "threat")
                .collect(),
            indicator,
            canonical,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ghost_core::provenance::{
        Credibility, ObservationDraft, ObservationObject, Predicate, Reliability, SourceInfo,
        SourceOutcome,
    };
    use ghost_core::{EntityRef, NewInvestigation, OpsecProfile, SourceClass};
    use serde_json::json;

    use crate::Workspace;

    fn source(id: &'static str) -> SourceInfo {
        SourceInfo {
            id,
            name: id,
            class: SourceClass::ThirdPartyPassive,
            reliability: Reliability::B,
            independence_group: id,
            url: "",
        }
    }

    fn obs(
        subject: &EntityRef,
        predicate: Predicate,
        object: ObservationObject,
        at: &str,
    ) -> ObservationDraft {
        ObservationDraft {
            subject: subject.clone(),
            predicate,
            object,
            observed_at: at.into(),
            method: "test",
            credibility: Credibility::PROBABLE,
            transformations: vec![],
            qualifiers: json!({}),
            artifact: None,
        }
    }

    #[test]
    fn latest_verdict_per_source_and_hash_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let id = ws
            .create(&NewInvestigation {
                name: "T".into(),
                objective: "T".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Strict,
            })
            .unwrap()
            .id;
        let ip = EntityRef::ip("198.51.100.7").unwrap();
        let verdict = Predicate::new("threat.verdict", None);
        let malware = Predicate::new("threat.malware", Some("associated_with"));
        let lit = |v: &str| ObservationObject::Literal(v.into());
        let run = ws.begin_run(id, "threat", &ip, &json!({})).unwrap();
        for (src, value, at) in [
            ("vt", "malicious", "2026-01-01T00:00:00Z"),
            ("vt", "no_reports", "2026-02-01T00:00:00Z"),
            ("otx", "low", "2026-01-15T00:00:00Z"),
        ] {
            ws.ingest(
                id,
                run,
                &SourceOutcome {
                    source: source(src),
                    artifacts: vec![],
                    observations: vec![obs(&ip, verdict, lit(value), at)],
                    warnings: vec![],
                    notes: vec![],
                },
            )
            .unwrap();
        }
        ws.ingest(
            id,
            run,
            &SourceOutcome {
                source: source("abusech"),
                artifacts: vec![],
                observations: vec![obs(
                    &ip,
                    malware,
                    ObservationObject::Entity(EntityRef::malware("Emotet").unwrap()),
                    "2026-02-01T00:00:00Z",
                )],
                warnings: vec![],
                notes: vec![],
            },
        )
        .unwrap();
        let doc = EntityRef::document(&"a".repeat(64), Some("x.pdf")).unwrap();
        ws.ingest(
            id,
            run,
            &SourceOutcome {
                source: source("file_metadata"),
                artifacts: vec![],
                observations: vec![obs(
                    &doc,
                    Predicate::new("file.md5", None),
                    lit("44d88612fea8a8f36de82e1278abb02f"),
                    "2026-01-01T00:00:00Z",
                )],
                warnings: vec![],
                notes: vec![],
            },
        )
        .unwrap();

        let list = ws.threat_targets(id).unwrap();
        let item = list.iter().find(|i| i.kind == "ip").unwrap();
        assert_eq!(item.verdicts, ["low", "no_reports"]);
        assert!(list.iter().any(|i| i.kind == "document"));
        assert!(!list.iter().any(|i| i.kind == "malware"));

        let view = ws.threat_view(id, &item.entity_id).unwrap();
        assert_eq!(view.canonical, "198.51.100.7");
        assert_eq!(
            view.facts
                .iter()
                .filter(|f| f.predicate == "threat.verdict")
                .count(),
            3
        );
        assert!(
            view.relationships
                .iter()
                .any(|r| r.kind == "associated_with")
        );

        assert_eq!(
            ws.document_by_hash(id, "file.md5", "44D88612FEA8A8F36DE82E1278ABB02F")
                .unwrap(),
            Some("a".repeat(64))
        );
        assert_eq!(ws.document_by_hash(id, "file.sha1", "00").unwrap(), None);
    }
}
