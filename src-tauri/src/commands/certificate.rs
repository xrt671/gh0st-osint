//! Certificate Intelligence.

use std::sync::Arc;

use ghost_core::InvestigationId;
use ghost_core::entity::canonical_domain;
use ghost_engine::{CertificateRequest, JobEvent, JobSummary};
use ghost_store::cert_views::CertificateView;
use ghost_store::views::InvestigatedTarget;
use tauri::State;
use tauri::ipc::Channel;

use crate::commands::investigations::AppState;
use crate::error::AppError;

/// Certificados de un dominio (CT y, con perfil activo, handshake TLS). El progreso llega
/// por `on_event`.
#[tauri::command]
#[specta::specta]
pub async fn run_certificate_lookup(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    domain: String,
    request: CertificateRequest,
    on_event: Channel<JobEvent>,
) -> Result<JobSummary, AppError> {
    let engine = Arc::clone(&state.engine);
    engine
        .run_certificate(investigation_id, &domain, request, move |event| {
            if let Err(error) = on_event.send(event) {
                tracing::warn!(%error, "no se pudo enviar un evento de progreso a la interfaz");
            }
        })
        .await
        .map_err(AppError::from)
}

#[tauri::command]
#[specta::specta]
pub async fn get_certificate_view(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    domain: String,
) -> Result<CertificateView, AppError> {
    let canonical = canonical_domain(&domain).map_err(AppError::invalid_domain)?;
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        Ok(engine
            .workspace()
            .certificate_view(investigation_id, &canonical)?)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

#[tauri::command]
#[specta::specta]
pub async fn list_certificate_targets(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<Vec<InvestigatedTarget>, AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        Ok(engine
            .workspace()
            .investigated(investigation_id, "certificate")?)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}
