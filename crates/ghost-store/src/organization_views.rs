//! Vistas de lectura del módulo Organization Intelligence.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::error::{Result, StoreError};
use crate::file::InvestigationFile;
use crate::views::{EntitySummary, FactView, RelationshipView, RunView, count, split_list};

/// Organización conocida en la investigación (investigada o no).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct OrganizationListItem {
    pub entity_id: String,
    pub name: String,
    /// LEI, si alguna fuente lo ha registrado.
    pub lei: Option<String>,
    /// Última vez que se investigó con Organization Intelligence.
    pub last_run_at: Option<String>,
    /// Relaciones con otras entidades (registros, certificados, bloques, documentos…).
    pub relationships: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct OrganizationView {
    pub organization: EntitySummary,
    /// Datos registrales, web, sector, matrices… (`org.*`).
    pub facts: Vec<FactView>,
    /// Filiales: organizaciones que declaran a esta como matriz (`org.parent` entrante).
    pub subsidiaries: Vec<FactView>,
    /// Todas sus relaciones en el grafo: los activos que la investigación ya le asocia.
    pub relationships: Vec<RelationshipView>,
    pub runs: Vec<RunView>,
}

impl InvestigationFile {
    pub(crate) fn organizations(&self) -> Result<Vec<OrganizationListItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.display_value,
                    (SELECT o.object_value FROM observation o
                      WHERE o.subject_id = e.id AND o.predicate = 'org.lei'
                      ORDER BY o.observed_at DESC LIMIT 1),
                    (SELECT max(r.started_at) FROM collection_run r
                      WHERE r.input_entity_id = e.id AND r.module = 'organization') AS last_run,
                    (SELECT count(*) FROM relationship r
                      WHERE r.from_id = e.id OR r.to_id = e.id) AS relationships
             FROM entity e WHERE e.kind = 'organization'
             ORDER BY last_run IS NULL, last_run DESC, relationships DESC, e.canonical_value
             LIMIT 2000",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(OrganizationListItem {
                entity_id: r.get(0)?,
                name: r.get(1)?,
                lei: r.get(2)?,
                last_run_at: r.get(3)?,
                relationships: count(r.get(4)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Entidad organización con ese LEI (la que lo tiene registrado más recientemente).
    pub(crate) fn organization_by_lei(&self, lei: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT o.subject_id FROM observation o JOIN entity e ON e.id = o.subject_id
                 WHERE o.predicate = 'org.lei' AND o.object_value = ?1 AND e.kind = 'organization'
                 ORDER BY o.observed_at DESC LIMIT 1",
                [lei],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub(crate) fn organization_view(&self, entity_id: &str) -> Result<OrganizationView> {
        let organization = self
            .conn
            .query_row(
                "SELECT id, kind, display_value, first_seen, last_seen FROM entity
                 WHERE id = ?1 AND kind = 'organization'",
                [entity_id],
                |r| {
                    Ok(EntitySummary {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        value: r.get(2)?,
                        first_seen: r.get(3)?,
                        last_seen: r.get(4)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| StoreError::EntityNotFound(entity_id.to_owned()))?;

        let mut stmt = self.conn.prepare(
            "SELECT 'org.parent', e.display_value, e.id, min(o.observed_at), max(o.observed_at),
                    count(*), group_concat(DISTINCT coalesce(s.name, o.source_id)), o.qualifiers,
                    rel.status, rel.confidence
             FROM observation o
             JOIN entity e ON e.id = o.subject_id
             LEFT JOIN source s ON s.id = o.source_id
             LEFT JOIN relationship rel ON rel.from_id = o.subject_id AND rel.to_id = o.object_id
                  AND rel.kind = 'subsidiary_of'
             WHERE o.predicate = 'org.parent' AND o.object_id = ?1
             GROUP BY e.id
             ORDER BY e.canonical_value",
        )?;
        let subsidiaries = stmt
            .query_map(params![entity_id], |r| {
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

        Ok(OrganizationView {
            facts: self.facts(entity_id, "org.")?,
            subsidiaries,
            relationships: self.relationships_of(entity_id)?,
            runs: self
                .runs_for(entity_id)?
                .into_iter()
                .filter(|r| r.module == "organization")
                .collect(),
            organization,
        })
    }
}

#[cfg(test)]
mod tests {
    use ghost_core::provenance::{
        Credibility, ObservationDraft, ObservationObject, Predicate, Reliability, SourceInfo,
        SourceOutcome,
    };
    use ghost_core::{EntityRef, NewInvestigation, OpsecProfile, SourceClass};
    use serde_json::json;

    use crate::Workspace;

    const GLEIF: SourceInfo = SourceInfo {
        id: "gleif",
        name: "GLEIF",
        class: SourceClass::ThirdPartyPassive,
        reliability: Reliability::A,
        independence_group: "gleif",
        url: "",
    };

    #[test]
    fn lists_organizations_and_builds_the_view() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let id = ws
            .create(&NewInvestigation {
                name: "Org".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Standard,
            })
            .unwrap()
            .id;
        let parent = EntityRef::organization("TELEFONICA SA").unwrap();
        let child = EntityRef::organization("ACENS TECHNOLOGIES SL").unwrap();
        let run = ws
            .begin_run(id, "organization", &parent, &json!({}))
            .unwrap();
        let obs = |subject: &EntityRef, predicate, object| ObservationDraft {
            subject: subject.clone(),
            predicate,
            object,
            observed_at: "2026-12-01T10:00:00.000Z".into(),
            method: "test",
            credibility: Credibility::PROBABLE,
            transformations: vec![],
            qualifiers: json!({}),
            artifact: None,
        };
        let lei = Predicate::new("org.lei", None);
        let parent_of = Predicate::new("org.parent", Some("subsidiary_of"));
        let lit = |v: &str| ObservationObject::Literal(v.into());
        ws.ingest(
            id,
            run,
            &SourceOutcome {
                source: GLEIF,
                artifacts: vec![],
                observations: vec![
                    obs(&parent, lei, lit("549300EEJH4FEPDBBR25")),
                    obs(&child, lei, lit("549300MT8R722T08SG41")),
                    obs(&child, parent_of, ObservationObject::Entity(parent.clone())),
                ],
                warnings: vec![],
                notes: vec![],
            },
        )
        .unwrap();

        let list = ws.organizations(id).unwrap();
        // La investigada primero.
        assert_eq!(list[0].name, "TELEFONICA SA");
        assert!(list[0].last_run_at.is_some());
        assert_eq!(list[1].lei.as_deref(), Some("549300MT8R722T08SG41"));
        assert_eq!(list[1].relationships, 1);

        let entity = ws
            .organization_by_lei(id, "549300EEJH4FEPDBBR25")
            .unwrap()
            .unwrap();
        let view = ws.organization_view(id, &entity).unwrap();
        assert_eq!(view.subsidiaries.len(), 1);
        assert_eq!(view.subsidiaries[0].value, "ACENS TECHNOLOGIES SL");
        assert_eq!(view.relationships.len(), 1);
        assert_eq!(view.runs.len(), 1);
        assert!(ws.organization_view(id, "no-existe").is_err());
    }
}
