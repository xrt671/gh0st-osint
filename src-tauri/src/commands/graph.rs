//! Mapa interactivo: expansión de nodos, vistas guardadas y exportación.
//!
//! La exportación escribe solo en la ruta que el usuario elige en el diálogo del sistema: la
//! WebView aporta el contenido, nunca la ruta (docs/security/threat-model.md).

use std::sync::Arc;

use base64::Engine as _;
use ghost_core::InvestigationId;
use ghost_engine::{ExpansionModule, ExpansionOption, JobEvent, JobSummary};
use ghost_store::graph_views::GraphViewRecord;
use serde::Deserialize;
use tauri::ipc::Channel;
use tauri::{State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::commands::investigations::{AppState, safe_file_stem};
use crate::error::AppError;

/// Tamaño máximo de un archivo exportado.
const MAX_EXPORT_BYTES: usize = 64 * 1024 * 1024;

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

/// Módulos que se pueden lanzar sobre una entidad (registro por tipo de entidad).
#[tauri::command]
#[specta::specta]
pub async fn list_expansions(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    entity_id: String,
) -> Result<Vec<ExpansionOption>, AppError> {
    let engine = Arc::clone(&state.engine);
    blocking(move || Ok(engine.expansion_options(investigation_id, &entity_id)?)).await
}

/// Lanza un módulo sobre una entidad del mapa con su configuración por defecto.
#[tauri::command]
#[specta::specta]
pub async fn expand_entity(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    entity_id: String,
    module: ExpansionModule,
    on_event: Channel<JobEvent>,
) -> Result<JobSummary, AppError> {
    let engine = Arc::clone(&state.engine);
    engine
        .expand(investigation_id, &entity_id, module, move |event| {
            if let Err(error) = on_event.send(event) {
                tracing::warn!(%error, "no se pudo enviar un evento de progreso a la interfaz");
            }
        })
        .await
        .map_err(AppError::from)
}

#[tauri::command]
#[specta::specta]
pub async fn list_graph_views(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<Vec<GraphViewRecord>, AppError> {
    let workspace = Arc::clone(&state.workspace);
    blocking(move || Ok(workspace.graph_views(investigation_id)?)).await
}

/// Guarda una vista (filtros, foco, posiciones). Con un nombre existente, la sustituye.
#[tauri::command]
#[specta::specta]
pub async fn save_graph_view(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    name: String,
    view_state: String,
) -> Result<GraphViewRecord, AppError> {
    let workspace = Arc::clone(&state.workspace);
    blocking(move || Ok(workspace.save_graph_view(investigation_id, &name, &view_state)?)).await
}

#[tauri::command]
#[specta::specta]
pub async fn delete_graph_view(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    view_id: String,
) -> Result<(), AppError> {
    let workspace = Arc::clone(&state.workspace);
    blocking(move || Ok(workspace.delete_graph_view(investigation_id, &view_id)?)).await
}

/// Formato de exportación del mapa.
#[derive(Debug, Clone, Copy, Deserialize, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum GraphExportFormat {
    /// Imagen; `content` es PNG en base64.
    Png,
    /// JSON con nodos, aristas y su procedencia.
    Json,
    /// GraphML (Gephi, yEd, Maltego, Cytoscape…).
    Graphml,
}

impl GraphExportFormat {
    const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Json => "json",
            Self::Graphml => "graphml",
        }
    }
}

/// Pide un destino al usuario y escribe el mapa exportado. `None` si cancela.
#[tauri::command]
#[specta::specta]
pub async fn export_graph(
    window: WebviewWindow,
    format: GraphExportFormat,
    file_name: String,
    content: String,
    dialog_title: String,
) -> Result<Option<String>, AppError> {
    let bytes = match format {
        GraphExportFormat::Png => base64::engine::general_purpose::STANDARD
            .decode(content.as_bytes())
            .map_err(|_| {
                AppError::invalid("content", "invalid", "PNG en base64 no válido".into())
            })?,
        GraphExportFormat::Json | GraphExportFormat::Graphml => content.into_bytes(),
    };
    if bytes.is_empty() || bytes.len() > MAX_EXPORT_BYTES {
        return Err(AppError::invalid(
            "content",
            "too_large",
            "archivo vacío o demasiado grande".into(),
        ));
    }
    blocking(move || {
        let extension = format.extension();
        let picked = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(dialog_title)
            .set_file_name(format!("{}.{extension}", safe_file_stem(&file_name)))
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
        std::fs::write(&path, &bytes)
            .map_err(|e| AppError::internal("No se pudo escribir el archivo", &e))?;
        Ok(Some(path.display().to_string()))
    })
    .await
}
