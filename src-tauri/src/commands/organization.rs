//! Organization Intelligence.

use std::sync::Arc;

use ghost_core::InvestigationId;
use ghost_engine::{JobEvent, JobSummary, OrganizationCandidate, OrganizationRequest};
use ghost_store::organization_views::{OrganizationListItem, OrganizationView};
use tauri::State;
use tauri::ipc::Channel;

use crate::commands::investigations::AppState;
use crate::error::AppError;

/// Candidatos en GLEIF por nombre o LEI. No se guarda nada.
#[tauri::command]
#[specta::specta]
pub async fn search_organizations(
    state: State<'_, AppState>,
    query: String,
) -> Result<Vec<OrganizationCandidate>, AppError> {
    let engine = Arc::clone(&state.engine);
    engine
        .search_organizations(&query)
        .await
        .map_err(AppError::from)
}

/// Investiga la organización con ese LEI.
#[tauri::command]
#[specta::specta]
pub async fn run_organization_lookup(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    lei: String,
    name: String,
    request: OrganizationRequest,
    on_event: Channel<JobEvent>,
) -> Result<JobSummary, AppError> {
    let engine = Arc::clone(&state.engine);
    engine
        .run_organization(investigation_id, &lei, &name, request, move |event| {
            if let Err(error) = on_event.send(event) {
                tracing::warn!(%error, "no se pudo enviar un evento de progreso a la interfaz");
            }
        })
        .await
        .map_err(AppError::from)
}

/// Organizaciones de la investigación (investigadas o encontradas por otros módulos).
#[tauri::command]
#[specta::specta]
pub async fn list_organizations(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<Vec<OrganizationListItem>, AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        Ok(engine.workspace().organizations(investigation_id)?)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

#[tauri::command]
#[specta::specta]
pub async fn get_organization_view(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    entity_id: String,
) -> Result<OrganizationView, AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        Ok(engine
            .workspace()
            .organization_view(investigation_id, &entity_id)?)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}
