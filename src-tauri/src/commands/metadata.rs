//! Metadata Intelligence: análisis de archivos locales.
//!
//! Los archivos se eligen con el diálogo del sistema abierto desde Rust: la WebView nunca envía
//! ni recibe rutas.

use std::sync::Arc;

use ghost_core::InvestigationId;
use ghost_engine::{MetadataFileResult, MetadataProgress};
use ghost_store::metadata_views::MetadataView;
use ghost_store::views::InvestigatedTarget;
use tauri::ipc::Channel;
use tauri::{State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::commands::investigations::AppState;
use crate::error::AppError;

/// Pide al usuario uno o varios archivos y los analiza. `None` si cancela.
#[tauri::command]
#[specta::specta]
pub async fn analyze_metadata_files(
    window: WebviewWindow,
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    dialog_title: String,
    on_progress: Channel<MetadataProgress>,
) -> Result<Option<Vec<MetadataFileResult>>, AppError> {
    let picked = tauri::async_runtime::spawn_blocking(move || {
        window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(dialog_title)
            .blocking_pick_files()
            .map(|files| {
                files
                    .into_iter()
                    .filter_map(|f| f.into_path().ok())
                    .collect::<Vec<_>>()
            })
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?;
    let Some(paths) = picked.filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    let engine = Arc::clone(&state.engine);
    engine
        .analyze_files(investigation_id, paths, move |progress| {
            if let Err(error) = on_progress.send(progress) {
                tracing::warn!(%error, "no se pudo enviar el progreso a la interfaz");
            }
        })
        .await
        .map(Some)
        .map_err(AppError::from)
}

#[tauri::command]
#[specta::specta]
pub async fn get_metadata_view(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    sha256: String,
) -> Result<MetadataView, AppError> {
    let canonical = ghost_core::EntityRef::document(&sha256, None)
        .map_err(|e| AppError::invalid_field("sha256", e))?
        .canonical()
        .to_owned();
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        Ok(engine
            .workspace()
            .metadata_view(investigation_id, &canonical)?)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

#[tauri::command]
#[specta::specta]
pub async fn list_metadata_documents(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<Vec<InvestigatedTarget>, AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        Ok(engine
            .workspace()
            .investigated(investigation_id, "metadata")?)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}
