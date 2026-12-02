//! Motor de inferencia y decisiones del analista sobre relaciones.

use std::sync::Arc;

use ghost_core::InvestigationId;
use ghost_store::{AnalystDecision, InferenceOverview, InferenceStats, RelationshipExplanation};
use tauri::State;

use crate::commands::investigations::AppState;
use crate::error::AppError;

/// Ejecuta en un hilo de bloqueo una operación del almacén.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

/// Recalcula las relaciones inferidas (también se recalculan tras cada recolección).
#[tauri::command]
#[specta::specta]
pub async fn run_inference(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<InferenceStats, AppError> {
    let engine = Arc::clone(&state.engine);
    blocking(move || Ok(engine.workspace().run_inference(investigation_id)?)).await
}

/// Reglas y relaciones inferidas de la investigación.
#[tauri::command]
#[specta::specta]
pub async fn get_inference_overview(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<InferenceOverview, AppError> {
    let engine = Arc::clone(&state.engine);
    blocking(move || Ok(engine.workspace().inference_overview(investigation_id)?)).await
}

/// Por qué existe una relación: observaciones que la sostienen o derivaciones de reglas.
#[tauri::command]
#[specta::specta]
pub async fn explain_relationship(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    relationship_id: String,
) -> Result<RelationshipExplanation, AppError> {
    let engine = Arc::clone(&state.engine);
    blocking(move || {
        Ok(engine
            .workspace()
            .explain_relationship(investigation_id, &relationship_id)?)
    })
    .await
}

/// Verifica, disputa o refuta una relación, o la devuelve al cálculo automático.
#[tauri::command]
#[specta::specta]
pub async fn set_relationship_status(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    relationship_id: String,
    decision: AnalystDecision,
    reason: Option<String>,
) -> Result<(), AppError> {
    let engine = Arc::clone(&state.engine);
    blocking(move || {
        Ok(engine.workspace().set_relationship_status(
            investigation_id,
            &relationship_id,
            decision,
            reason.as_deref(),
        )?)
    })
    .await
}
