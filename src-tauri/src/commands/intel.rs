//! Recolección (Domain Intelligence), procedencia, grafo y ajustes de red.

use std::sync::Arc;

use ghost_core::InvestigationId;
use ghost_core::entity::canonical_domain;
use ghost_core::settings::NetworkSettings;
use ghost_engine::{DomainRequest, Engine, JobEvent, JobSummary};
use ghost_store::views::{
    ArtifactView, DomainView, EntityProvenance, GraphData, InvestigatedTarget,
};
use tauri::State;
use tauri::ipc::Channel;

use crate::commands::investigations::AppState;
use crate::error::AppError;

/// Ejecuta una operación del motor que bloquea (almacenamiento) fuera del hilo de la interfaz.
async fn blocking<T, F>(state: &State<'_, AppState>, op: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce(&Engine) -> Result<T, AppError> + Send + 'static,
{
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || op(&engine))
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

/// Investiga un dominio. El progreso llega por `on_event`; el resultado final se devuelve.
#[tauri::command]
#[specta::specta]
pub async fn run_domain_lookup(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    domain: String,
    request: DomainRequest,
    on_event: Channel<JobEvent>,
) -> Result<JobSummary, AppError> {
    let engine = Arc::clone(&state.engine);
    engine
        .run_domain(investigation_id, &domain, request, move |event| {
            if let Err(error) = on_event.send(event) {
                tracing::warn!(%error, "no se pudo enviar un evento de progreso a la interfaz");
            }
        })
        .await
        .map_err(AppError::from)
}

/// Solicita cancelar una tarea en curso. `false` si ya había terminado.
#[tauri::command]
#[specta::specta]
pub fn cancel_job(state: State<'_, AppState>, job_id: String) -> bool {
    job_id.parse().is_ok_and(|id| state.engine.cancel(id))
}

#[tauri::command]
#[specta::specta]
pub async fn get_domain_view(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    domain: String,
) -> Result<DomainView, AppError> {
    let canonical = canonical_domain(&domain).map_err(AppError::invalid_domain)?;
    blocking(&state, move |e| {
        Ok(e.workspace().domain_view(investigation_id, &canonical)?)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn list_investigated_domains(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<Vec<InvestigatedTarget>, AppError> {
    blocking(&state, move |e| {
        Ok(e.workspace().investigated(investigation_id, "domain")?)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn get_entity_provenance(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    entity_id: String,
) -> Result<EntityProvenance, AppError> {
    blocking(&state, move |e| {
        Ok(e.workspace()
            .entity_provenance(investigation_id, &entity_id)?)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn get_artifact(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    artifact_id: String,
) -> Result<ArtifactView, AppError> {
    blocking(&state, move |e| {
        Ok(e.workspace().artifact(investigation_id, &artifact_id)?)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn get_graph(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    max_edges: u32,
) -> Result<GraphData, AppError> {
    blocking(&state, move |e| {
        Ok(e.workspace().graph(investigation_id, max_edges)?)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn get_network_settings(state: State<'_, AppState>) -> Result<NetworkSettings, AppError> {
    blocking(&state, |e| Ok(e.network_settings()?)).await
}

#[tauri::command]
#[specta::specta]
pub async fn set_network_settings(
    state: State<'_, AppState>,
    settings: NetworkSettings,
) -> Result<NetworkSettings, AppError> {
    blocking(&state, move |e| Ok(e.set_network_settings(settings)?)).await
}
