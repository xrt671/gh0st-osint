//! IP Intelligence y base de geolocalización local.

use std::sync::Arc;

use ghost_core::InvestigationId;
use ghost_engine::{Engine, GeoDbStatus, IpRequest, JobEvent, JobSummary};
use ghost_store::ip_views::{IpCandidate, IpView};
use ghost_store::views::InvestigatedTarget;
use tauri::ipc::Channel;
use tauri::{State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::commands::investigations::AppState;
use crate::error::AppError;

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

/// Investiga una dirección IP pública. El progreso llega por `on_event`.
#[tauri::command]
#[specta::specta]
pub async fn run_ip_lookup(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    ip: String,
    request: IpRequest,
    on_event: Channel<JobEvent>,
) -> Result<JobSummary, AppError> {
    let engine = Arc::clone(&state.engine);
    engine
        .run_ip(investigation_id, &ip, request, move |event| {
            if let Err(error) = on_event.send(event) {
                tracing::warn!(%error, "no se pudo enviar un evento de progreso a la interfaz");
            }
        })
        .await
        .map_err(AppError::from)
}

#[tauri::command]
#[specta::specta]
pub async fn get_ip_view(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    ip: String,
) -> Result<IpView, AppError> {
    let canonical = ip
        .trim()
        .parse::<std::net::IpAddr>()
        .map_err(|_| AppError::invalid_ip(ghost_core::entity::CanonicalError::InvalidIp))?
        .to_string();
    blocking(&state, move |e| {
        Ok(e.workspace().ip_view(investigation_id, &canonical)?)
    })
    .await
}

/// IPs conocidas en la investigación (p. ej. por el DNS de los dominios investigados).
#[tauri::command]
#[specta::specta]
pub async fn list_ip_candidates(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<Vec<IpCandidate>, AppError> {
    blocking(&state, move |e| {
        Ok(e.workspace().ip_candidates(investigation_id)?)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn list_investigated_ips(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<Vec<InvestigatedTarget>, AppError> {
    blocking(&state, move |e| {
        Ok(e.workspace().investigated(investigation_id, "ip")?)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub fn get_geo_db_status(state: State<'_, AppState>) -> GeoDbStatus {
    state.engine.geo_status()
}

/// Descarga DB-IP City Lite a través de la red configurada (proxy incluido).
#[tauri::command]
#[specta::specta]
pub async fn download_geo_db(state: State<'_, AppState>) -> Result<GeoDbStatus, AppError> {
    let engine = Arc::clone(&state.engine);
    engine.download_geo_database().await.map_err(AppError::from)
}

/// Pide al usuario un archivo `.mmdb` y lo instala. `None` si cancela.
#[tauri::command]
#[specta::specta]
pub async fn import_geo_db(
    window: WebviewWindow,
    state: State<'_, AppState>,
    dialog_title: String,
) -> Result<Option<GeoDbStatus>, AppError> {
    let picked = tauri::async_runtime::spawn_blocking(move || {
        window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(dialog_title)
            .add_filter("MaxMind DB", &["mmdb"])
            .blocking_pick_file()
            .and_then(|p| p.into_path().ok())
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?;
    let Some(path) = picked else {
        return Ok(None);
    };
    let engine = Arc::clone(&state.engine);
    engine
        .import_geo_database(path)
        .await
        .map(Some)
        .map_err(AppError::from)
}
