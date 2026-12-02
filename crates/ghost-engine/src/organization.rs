//! Módulo Organization Intelligence: datos corporativos públicos de una organización
//! identificada por su LEI.
//!
//! - Búsqueda de candidatos en GLEIF por nombre o LEI (no se guarda: solo sirve para elegir).
//! - Registro LEI (GLEIF): razón social, registro mercantil, direcciones, estado, matriz
//!   directa y última, filiales directas.
//! - Wikidata (por el LEI): web oficial, sector, fundación, sede, cotización, cuentas
//!   corporativas, matriz y filiales.
//!
//! Los activos que la investigación ya asocia a la organización (dominios, certificados,
//! bloques de red, documentos…) salen del grafo, sin consultas.

use std::sync::Arc;

use ghost_core::{EntityRef, InvestigationId};
use ghost_sources::{gleif, wikidata};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::jobs::{JobEvent, JobSummary, Step};
use crate::runner::{Emit, step, with_source};
use crate::{Engine, EngineError};

pub const MODULE: &str = "organization";
const MAX_QUERY: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct OrganizationRequest {
    pub gleif: bool,
    pub wikidata: bool,
}

/// Resultado de una búsqueda en GLEIF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct OrganizationCandidate {
    pub lei: String,
    pub legal_name: String,
    pub other_names: Vec<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub legal_form: Option<String>,
    pub registered_as: Option<String>,
    /// `ACTIVE` / `INACTIVE`.
    pub entity_status: Option<String>,
    /// `ISSUED`, `LAPSED`…
    pub lei_status: Option<String>,
}

impl From<gleif::LeiRecord> for OrganizationCandidate {
    fn from(r: gleif::LeiRecord) -> Self {
        Self {
            lei: r.lei,
            legal_name: r.legal_name,
            other_names: r.other_names.into_iter().take(3).collect(),
            country: r.legal_address.country,
            city: r.legal_address.city,
            legal_form: r.legal_form,
            registered_as: r.registered_as,
            entity_status: r.entity_status,
            lei_status: r.registration_status,
        }
    }
}

fn parse_lei(lei: &str) -> Result<String, EngineError> {
    let lei = lei.trim().to_ascii_uppercase();
    if gleif::is_valid_lei(&lei) {
        Ok(lei)
    } else {
        Err(EngineError::InvalidLei)
    }
}

impl Engine {
    /// Busca organizaciones en GLEIF por nombre o LEI.
    pub async fn search_organizations(
        &self,
        query: &str,
    ) -> Result<Vec<OrganizationCandidate>, EngineError> {
        let query = query.trim();
        if query.chars().count() < 2
            || query.chars().count() > MAX_QUERY
            || query.chars().any(char::is_control)
        {
            return Err(EngineError::InvalidQuery);
        }
        let (job, cancel) = self.register_job();
        let result = gleif::search(&self.net(), query, &cancel).await;
        self.unregister_job(job);
        match result {
            Ok(records) => Ok(records
                .into_iter()
                .map(OrganizationCandidate::from)
                .collect()),
            Err(ghost_sources::SourceError::Net(error)) => Err(EngineError::Net(error)),
            Err(error) => Err(EngineError::Internal(error.to_string())),
        }
    }

    /// Investiga la organización con ese LEI. `name` es su razón social (la de la búsqueda):
    /// solo da nombre a la ejecución; los datos se guardan con el nombre que devuelve GLEIF.
    pub async fn run_organization(
        &self,
        investigation: InvestigationId,
        lei: &str,
        name: &str,
        request: OrganizationRequest,
        emit: impl Fn(JobEvent) + Send + Sync + 'static,
    ) -> Result<JobSummary, EngineError> {
        let lei = parse_lei(lei)?;
        let target = EntityRef::organization(name)?;
        if !(request.gleif || request.wikidata) {
            return Err(EngineError::NothingToDo);
        }
        let params = json!({ "lei": lei, "gleif": request.gleif, "wikidata": request.wikidata });
        let emit: Emit = Arc::new(emit);
        self.run_job(
            investigation,
            MODULE,
            target,
            params,
            emit,
            |ctx| async move {
                let (registry, wiki) = tokio::join!(
                    step(
                        Arc::clone(&ctx),
                        Step::Lei,
                        gleif::SOURCE.class,
                        request.gleif,
                        |c| {
                            let lei = lei.clone();
                            async move {
                                with_source(
                                    &c,
                                    Step::Lei,
                                    gleif::SOURCE,
                                    gleif::collect(&c.net, &lei, &c.cancel),
                                )
                                .await
                            }
                        }
                    ),
                    step(
                        Arc::clone(&ctx),
                        Step::Wikidata,
                        wikidata::SOURCE.class,
                        request.wikidata,
                        |c| {
                            let lei = lei.clone();
                            async move {
                                with_source(
                                    &c,
                                    Step::Wikidata,
                                    wikidata::SOURCE,
                                    wikidata::collect(&c.net, &c.target, &lei, &c.cancel),
                                )
                                .await
                            }
                        }
                    ),
                );
                vec![registry, wiki]
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use ghost_core::{NewInvestigation, OpsecProfile};
    use ghost_store::Workspace;

    use super::*;

    fn engine() -> (tempfile::TempDir, Engine, InvestigationId) {
        let dir = tempfile::tempdir().unwrap();
        let ws = Arc::new(Workspace::open(dir.path(), "test").unwrap());
        let id = ws
            .create(&NewInvestigation {
                name: "Org".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Strict,
            })
            .unwrap()
            .id;
        (dir, Engine::new(ws, "GH0ST-test").unwrap(), id)
    }

    #[tokio::test]
    async fn validates_lei_query_and_steps_without_network() {
        let (_dir, engine, id) = engine();
        let all = OrganizationRequest {
            gleif: true,
            wikidata: true,
        };
        assert!(matches!(
            engine
                .run_organization(id, "549300EEJH4FEPDBBR26", "X", all, |_| {})
                .await,
            Err(EngineError::InvalidLei)
        ));
        let none = OrganizationRequest {
            gleif: false,
            wikidata: false,
        };
        assert!(matches!(
            engine
                .run_organization(id, "549300eejh4fepdbbr25", "Telefonica SA", none, |_| {})
                .await,
            Err(EngineError::NothingToDo)
        ));
        assert!(matches!(
            engine.search_organizations(" a ").await,
            Err(EngineError::InvalidQuery)
        ));
    }

    #[test]
    fn candidates_keep_only_corporate_fields() {
        let record = gleif::LeiRecord {
            lei: "549300EEJH4FEPDBBR25".into(),
            legal_name: "TELEFONICA SA".into(),
            other_names: vec!["a".into(), "b".into(), "c".into(), "d".into()],
            ..gleif::LeiRecord::default()
        };
        let candidate = OrganizationCandidate::from(record);
        assert_eq!(candidate.other_names.len(), 3);
    }
}
