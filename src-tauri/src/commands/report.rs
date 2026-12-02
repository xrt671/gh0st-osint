//! Informes: vista previa del contenido y exportación.
//!
//! El informe se genera en el motor y Rust lo escribe solo en la ruta que el usuario elige en
//! el diálogo del sistema. Cada exportación queda en el historial con el SHA-256 del archivo.

use std::sync::Arc;

use ghost_core::InvestigationId;
use ghost_engine::ReportRequest;
use ghost_store::report_data::{ReportOptions, ReportSummary};
use tauri::{State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::commands::investigations::{AppState, safe_file_stem};
use crate::error::AppError;

/// Qué incluirá el informe con estas opciones.
#[tauri::command]
#[specta::specta]
pub async fn preview_report(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    options: ReportOptions,
) -> Result<ReportSummary, AppError> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || {
        Ok(engine.report_summary(investigation_id, options)?)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

/// Genera el informe, pide un destino y lo escribe. `None` si el usuario cancela.
#[tauri::command]
#[specta::specta]
pub async fn export_report(
    window: WebviewWindow,
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    request: ReportRequest,
    dialog_title: String,
) -> Result<Option<String>, AppError> {
    let engine = Arc::clone(&state.engine);
    let workspace = Arc::clone(&state.workspace);
    tauri::async_runtime::spawn_blocking(move || {
        let format = request.format;
        let report = engine.generate_report(investigation_id, request)?;
        let extension = report.extension;
        let picked = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(dialog_title)
            .set_file_name(format!("{}.{extension}", safe_file_stem(&report.title)))
            .add_filter(extension.to_uppercase(), &[extension])
            .blocking_save_file();
        let Some(mut path) = picked.and_then(|p| p.into_path().ok()) else {
            return Ok(None);
        };
        if path
            .extension()
            .is_none_or(|e| !e.eq_ignore_ascii_case(extension))
        {
            path.set_extension(extension);
        }
        std::fs::write(&path, &report.bytes)
            .map_err(|e| AppError::internal("No se pudo escribir el informe", &e))?;
        workspace.log_report(
            investigation_id,
            format.extension(),
            &report.title,
            &report.sha256,
        )?;
        Ok(Some(path.display().to_string()))
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}
