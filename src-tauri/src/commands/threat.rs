//! Threat Intelligence.

use std::sync::Arc;

use ghost_core::InvestigationId;
use ghost_core::custom_source::CustomSource;
use ghost_engine::{CustomSourceStatus, EngineError, JobEvent, JobSummary, ThreatRequest};
use ghost_store::threat_views::{ThreatListItem, ThreatView};
use tauri::State;
use tauri::ipc::Channel;

use crate::commands::investigations::AppState;
use crate::error::AppError;

/// Consulta la reputación de una IP, un dominio o un hash.
#[tauri::command]
#[specta::specta]
pub async fn run_threat_lookup(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    indicator: String,
    request: ThreatRequest,
    on_event: Channel<JobEvent>,
) -> Result<JobSummary, AppError> {
    let engine = Arc::clone(&state.engine);
    engine
        .run_threat(investigation_id, &indicator, request, move |event| {
            if let Err(error) = on_event.send(event) {
                tracing::warn!(%error, "no se pudo enviar un evento de progreso a la interfaz");
            }
        })
        .await
        .map_err(|error| match error {
            EngineError::InvalidInput(e) | EngineError::InvalidIp(e) => {
                AppError::invalid_field("indicator", e)
            }
            other => AppError::from(other),
        })
}

/// IPs, dominios, archivos y hashes de la investigación, con su último veredicto por fuente.
#[tauri::command]
#[specta::specta]
pub async fn list_threat_targets(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<Vec<ThreatListItem>, AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        Ok(engine.workspace().threat_targets(investigation_id)?)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

#[tauri::command]
#[specta::specta]
pub async fn get_threat_view(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    entity_id: String,
) -> Result<ThreatView, AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        Ok(engine
            .workspace()
            .threat_view(investigation_id, &entity_id)?)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

// ── Fuentes personalizadas ─────────────────────────────────────────────────────────────────

/// Fuentes personalizadas con el estado de su clave (nunca el valor).
#[tauri::command]
#[specta::specta]
pub async fn list_custom_sources(
    state: State<'_, AppState>,
) -> Result<Vec<CustomSourceStatus>, AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || Ok(engine.custom_sources()?))
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

/// Crea (sin `id`) o modifica una fuente personalizada.
#[tauri::command]
#[specta::specta]
pub async fn save_custom_source(
    state: State<'_, AppState>,
    source: CustomSource,
) -> Result<CustomSource, AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || Ok(engine.save_custom_source(source)?))
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

/// Borra una fuente personalizada y su clave. Lo ya recolectado se conserva.
#[tauri::command]
#[specta::specta]
pub async fn delete_custom_source(state: State<'_, AppState>, id: u32) -> Result<(), AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || Ok(engine.delete_custom_source(id)?))
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

/// Guarda la clave de una fuente personalizada en el llavero del sistema.
#[tauri::command]
#[specta::specta]
pub async fn set_custom_source_key(
    state: State<'_, AppState>,
    id: u32,
    value: String,
) -> Result<(), AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || Ok(engine.set_custom_source_key(id, &value)?))
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

#[tauri::command]
#[specta::specta]
pub async fn delete_custom_source_key(state: State<'_, AppState>, id: u32) -> Result<(), AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || Ok(engine.delete_custom_source_key(id)?))
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}
