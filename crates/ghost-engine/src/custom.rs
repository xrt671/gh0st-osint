//! Fuentes personalizadas: alta, edición y baja (Ajustes), y su paso en Threat Intelligence.
//!
//! Las definiciones se guardan en el catálogo; las claves, en el llavero del sistema
//! (`SecretKey::CustomSource(id)`). La interfaz nunca recibe una clave.

use std::sync::Arc;

use ghost_core::custom_source::{CustomSource, CustomSourceError, MAX_SOURCES};
use ghost_core::opsec::SourceClass;
use ghost_secrets::SecretKey;
use ghost_sources::custom;
use ghost_store::IngestStats;
use serde::Serialize;

use crate::jobs::{JobEvent, SkipReason, Step, StepOutcome, StepReport};
use crate::runner::{Run, skip, step};
use crate::{Engine, EngineError, blocking};

/// Fuente personalizada con el estado de su clave (nunca el valor).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CustomSourceStatus {
    pub source: CustomSource,
    pub key_configured: bool,
}

/// Una fuente elegida para una consulta, con su clave si la necesita.
pub(crate) struct Selected {
    pub source: CustomSource,
    /// `None` si la fuente necesita clave y no está configurada.
    pub key: Option<String>,
}

impl Engine {
    pub fn custom_sources(&self) -> Result<Vec<CustomSourceStatus>, EngineError> {
        self.workspace
            .custom_sources()?
            .into_iter()
            .map(|source| {
                let key_configured = match source.id {
                    Some(id) if source.auth.needs_key() => {
                        self.secrets.is_set(SecretKey::CustomSource(id))?
                    }
                    _ => false,
                };
                Ok(CustomSourceStatus {
                    source,
                    key_configured,
                })
            })
            .collect()
    }

    /// Crea (`id: None`) o sustituye una fuente personalizada.
    pub fn save_custom_source(&self, source: CustomSource) -> Result<CustomSource, EngineError> {
        let mut source = source.validated()?;
        let _guard = self
            .custom_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut all = self.workspace.custom_sources()?;
        if all
            .iter()
            .any(|s| s.id != source.id && s.name.eq_ignore_ascii_case(&source.name))
        {
            return Err(CustomSourceError::DuplicateName.into());
        }
        match source.id {
            Some(id) => {
                let slot = all
                    .iter_mut()
                    .find(|s| s.id == Some(id))
                    .ok_or(CustomSourceError::NotFound)?;
                *slot = source.clone();
            }
            None => {
                if all.len() >= MAX_SOURCES {
                    return Err(CustomSourceError::TooManySources.into());
                }
                let next = all.iter().filter_map(|s| s.id).max().unwrap_or(0) + 1;
                source.id = Some(next);
                all.push(source.clone());
            }
        }
        self.workspace.set_custom_sources(&all)?;
        // Una fuente que deja de usar clave no la conserva en el llavero.
        if let Some(id) = source.id
            && !source.auth.needs_key()
        {
            self.secrets.delete(SecretKey::CustomSource(id))?;
        }
        tracing::info!(id = source.id, "fuente personalizada guardada");
        Ok(source)
    }

    /// Borra la fuente y su clave. Lo ya recolectado se conserva en las investigaciones.
    pub fn delete_custom_source(&self, id: u32) -> Result<(), EngineError> {
        let _guard = self
            .custom_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut all = self.workspace.custom_sources()?;
        let before = all.len();
        all.retain(|s| s.id != Some(id));
        if all.len() == before {
            return Err(CustomSourceError::NotFound.into());
        }
        self.workspace.set_custom_sources(&all)?;
        self.secrets.delete(SecretKey::CustomSource(id))?;
        tracing::info!(id, "fuente personalizada borrada");
        Ok(())
    }

    fn existing_custom_source(&self, id: u32) -> Result<CustomSource, EngineError> {
        self.workspace
            .custom_sources()?
            .into_iter()
            .find(|s| s.id == Some(id))
            .ok_or_else(|| CustomSourceError::NotFound.into())
    }

    pub fn set_custom_source_key(&self, id: u32, value: &str) -> Result<(), EngineError> {
        self.existing_custom_source(id)?;
        Ok(self.secrets.set(SecretKey::CustomSource(id), value)?)
    }

    pub fn delete_custom_source_key(&self, id: u32) -> Result<(), EngineError> {
        self.existing_custom_source(id)?;
        Ok(self.secrets.delete(SecretKey::CustomSource(id))?)
    }

    /// Las fuentes pedidas, con su clave leída del llavero.
    pub(crate) async fn select_custom_sources(
        &self,
        ids: &[u32],
    ) -> Result<Vec<Selected>, EngineError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let all = self.workspace.custom_sources()?;
        let mut selected = Vec::new();
        for source in all {
            let Some(id) = source.id.filter(|id| ids.contains(id)) else {
                continue;
            };
            let key = if source.auth.needs_key() {
                self.secret(SecretKey::CustomSource(id)).await?
            } else {
                None
            };
            selected.push(Selected { source, key });
        }
        Ok(selected)
    }
}

/// Paso «Fuentes personalizadas»: consulta cada fuente elegida que admita el indicador y guarda
/// cada respuesta por separado, con su propia procedencia. Una fuente que falla no impide las
/// demás; el paso falla solo si fallan todas.
pub(crate) async fn custom_step(
    ctx: Arc<Run>,
    requested: bool,
    sources: Vec<Selected>,
) -> StepReport {
    let id = Step::CustomSources;
    if requested && sources.is_empty() {
        return skip(&ctx, id, SkipReason::NotApplicable);
    }
    step(
        ctx,
        id,
        SourceClass::ThirdPartyPassive,
        requested,
        |c| async move {
            let names: Vec<&str> = sources.iter().map(|s| s.source.name.as_str()).collect();
            let label = names.join(", ");
            (c.emit)(JobEvent::StepStarted {
                step: id,
                source: label.clone(),
            });
            let mut stats = IngestStats::default();
            let mut warnings = Vec::new();
            let mut notes = Vec::new();
            let mut succeeded = 0_usize;
            let mut failures = Vec::new();
            for selected in &sources {
                let name = &selected.source.name;
                if selected.source.auth.needs_key() && selected.key.is_none() {
                    failures.push(format!(
                        "{name}: falta la clave de API (configúrala en Ajustes)"
                    ));
                    continue;
                }
                let collected = custom::collect(
                    &c.net,
                    &c.target,
                    &selected.source,
                    selected.key.as_deref(),
                    &c.cancel,
                )
                .await;
                let outcome = match collected {
                    Ok(outcome) => outcome,
                    Err(error) if error.is_cancelled() => return StepOutcome::Cancelled,
                    Err(error) => {
                        failures.push(format!("{name}: {error}"));
                        continue;
                    }
                };
                warnings.extend(outcome.warnings.iter().map(|w| format!("{name}: {w}")));
                notes.extend(outcome.notes.iter().map(|n| format!("{name}: {n}")));
                let (investigation, run) = (c.investigation, c.run);
                match blocking(&c.workspace, move |ws| {
                    ws.ingest(investigation, run, &outcome)
                })
                .await
                {
                    Ok(s) => {
                        succeeded += 1;
                        stats.observations += s.observations;
                        stats.new_entities += s.new_entities;
                        stats.relationships += s.relationships;
                    }
                    Err(error) => {
                        tracing::error!(%error, "no se pudo guardar una fuente personalizada");
                        failures.push(format!("{name}: no se pudo guardar el resultado"));
                    }
                }
            }
            if succeeded == 0 {
                let message = failures.join(" · ");
                (c.emit)(JobEvent::StepFailed {
                    step: id,
                    source: label.clone(),
                    code: "all_failed".into(),
                    message: message.clone(),
                });
                return StepOutcome::Failed {
                    source: label,
                    code: "all_failed".into(),
                    message,
                };
            }
            // Las fuentes que fallaron dejan el resultado incompleto.
            warnings.splice(0..0, failures);
            (c.emit)(JobEvent::StepFinished {
                step: id,
                source: label.clone(),
                stats,
                warnings: warnings.clone(),
                notes: notes.clone(),
            });
            StepOutcome::Completed {
                source: label,
                stats,
                warnings,
                notes,
            }
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use ghost_core::custom_source::{CustomAuth, CustomField, IndicatorKind};
    use ghost_core::provenance::Reliability;
    use ghost_core::{InvestigationId, NewInvestigation, OpsecProfile};
    use ghost_secrets::MemoryStore;
    use ghost_store::Workspace;

    use super::*;

    fn engine() -> (tempfile::TempDir, Engine, InvestigationId) {
        let dir = tempfile::tempdir().unwrap();
        let ws = Arc::new(Workspace::open(dir.path(), "test").unwrap());
        let id = ws
            .create(&NewInvestigation {
                name: "Custom".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Strict,
            })
            .unwrap()
            .id;
        let engine = Engine::new(ws, "GH0ST-test")
            .unwrap()
            .with_secret_store(Arc::new(MemoryStore::default()));
        (dir, engine, id)
    }

    fn draft(name: &str, auth: CustomAuth) -> CustomSource {
        CustomSource {
            id: None,
            name: name.into(),
            url_template: "https://api.example.com/{indicator}".into(),
            kinds: vec![IndicatorKind::Ip],
            auth,
            reliability: Reliability::F,
            fields: vec![CustomField {
                label: "score".into(),
                pointer: "/score".into(),
            }],
        }
    }

    #[test]
    fn create_edit_and_delete_with_keys_in_the_keychain() {
        let (_dir, engine, _) = engine();
        let a = engine
            .save_custom_source(draft("A", CustomAuth::Bearer))
            .unwrap();
        let b = engine
            .save_custom_source(draft("B", CustomAuth::None))
            .unwrap();
        assert_eq!((a.id, b.id), (Some(1), Some(2)));
        assert!(matches!(
            engine.save_custom_source(draft("a", CustomAuth::None)),
            Err(EngineError::CustomSource(CustomSourceError::DuplicateName))
        ));

        engine.set_custom_source_key(1, "tok3n").unwrap();
        assert!(engine.custom_sources().unwrap()[0].key_configured);
        assert!(matches!(
            engine.set_custom_source_key(99, "x"),
            Err(EngineError::CustomSource(CustomSourceError::NotFound))
        ));

        // Al dejar de usar clave, se borra del llavero.
        let mut edited = a.clone();
        edited.auth = CustomAuth::None;
        engine.save_custom_source(edited).unwrap();
        assert_eq!(
            engine.secrets.get(SecretKey::CustomSource(1)).unwrap(),
            None
        );

        engine.delete_custom_source(2).unwrap();
        let left = engine.custom_sources().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].source.id, Some(1));
        assert!(engine.delete_custom_source(2).is_err());
    }

    #[test]
    fn invalid_definitions_are_rejected() {
        let (_dir, engine, _) = engine();
        let mut bad = draft("X", CustomAuth::None);
        bad.url_template = "http://api.example.com/{indicator}".into();
        assert!(matches!(
            engine.save_custom_source(bad),
            Err(EngineError::CustomSource(CustomSourceError::InvalidUrl))
        ));
    }

    #[tokio::test]
    async fn missing_key_fails_the_step_without_network() {
        let (_dir, engine, id) = engine();
        let source = engine
            .save_custom_source(draft("Con clave", CustomAuth::Bearer))
            .unwrap();
        let request = crate::ThreatRequest {
            virustotal: false,
            abusech: false,
            abuseipdb: false,
            otx: false,
            greynoise: false,
            internetdb: false,
            tor: false,
            custom: vec![source.id.unwrap()],
        };
        let summary = engine
            .run_threat(id, "8.8.8.8", request.clone(), |_| {})
            .await
            .unwrap();
        let report = summary
            .steps
            .iter()
            .find(|s| s.step == Step::CustomSources)
            .unwrap();
        assert!(matches!(
            &report.outcome,
            StepOutcome::Failed { message, .. } if message.contains("falta la clave")
        ));
        // Un dominio no lo admite la fuente (solo IP): no hay nada que hacer.
        assert!(matches!(
            engine.run_threat(id, "example.com", request, |_| {}).await,
            Err(EngineError::NothingToDo)
        ));
    }
}
