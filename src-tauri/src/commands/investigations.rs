//! Investigaciones, notas e historial de actividad.
//!
//! Todas las operaciones de almacenamiento son bloqueantes y se ejecutan en el pool de hilos
//! bloqueantes de Tauri, nunca en el hilo de la interfaz. Las rutas de exportación e
//! importación las elige el usuario en el diálogo del sistema: la WebView no puede indicar
//! rutas arbitrarias (docs/security/threat-model.md).

use std::sync::Arc;

use ghost_core::{InvestigationId, InvestigationPatch, NewInvestigation};
use ghost_store::model::{
    ActivityEntry, ChainStatus, InvestigationDetail, InvestigationMeta, InvestigationSummary, Note,
};
use ghost_store::{StoreError, Workspace};
use tauri::{State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

use crate::error::AppError;

const FILE_FILTER_NAME: &str = "GH0ST";
const FILE_EXTENSION: &str = "gh0st";
/// Extensión de las exportaciones anteriores al cambio de nombre; se siguen importando.
const LEGACY_FILE_EXTENSION: &str = "ghost";

#[derive(Debug)]
pub struct AppState {
    pub workspace: Arc<Workspace>,
    pub engine: Arc<ghost_engine::Engine>,
}

/// Ejecuta una operación del almacenamiento fuera del hilo de la interfaz.
async fn blocking<T, F>(state: &State<'_, AppState>, op: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce(&Workspace) -> Result<T, StoreError> + Send + 'static,
{
    let workspace = Arc::clone(&state.workspace);
    tauri::async_runtime::spawn_blocking(move || op(&workspace))
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
        .map_err(AppError::from)
}

#[tauri::command]
#[specta::specta]
pub async fn list_investigations(
    state: State<'_, AppState>,
) -> Result<Vec<InvestigationSummary>, AppError> {
    blocking(&state, Workspace::list).await
}

#[tauri::command]
#[specta::specta]
pub async fn create_investigation(
    state: State<'_, AppState>,
    input: NewInvestigation,
) -> Result<InvestigationSummary, AppError> {
    blocking(&state, move |ws| ws.create(&input)).await
}

#[tauri::command]
#[specta::specta]
pub async fn get_investigation(
    state: State<'_, AppState>,
    id: InvestigationId,
    mark_opened: bool,
) -> Result<InvestigationDetail, AppError> {
    blocking(&state, move |ws| ws.detail(id, mark_opened)).await
}

#[tauri::command]
#[specta::specta]
pub async fn update_investigation(
    state: State<'_, AppState>,
    id: InvestigationId,
    patch: InvestigationPatch,
) -> Result<InvestigationMeta, AppError> {
    blocking(&state, move |ws| ws.update(id, &patch)).await
}

#[tauri::command]
#[specta::specta]
pub async fn duplicate_investigation(
    state: State<'_, AppState>,
    id: InvestigationId,
    name: String,
) -> Result<InvestigationSummary, AppError> {
    blocking(&state, move |ws| ws.duplicate(id, &name)).await
}

/// Pide al usuario un destino y exporta. Devuelve la ruta elegida, o `None` si cancela.
#[tauri::command]
#[specta::specta]
pub async fn export_investigation(
    window: WebviewWindow,
    state: State<'_, AppState>,
    id: InvestigationId,
    dialog_title: String,
) -> Result<Option<String>, AppError> {
    blocking(&state, move |ws| {
        let name = ws.detail(id, false)?.meta.name;
        let picked = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(dialog_title)
            .set_file_name(format!("{}.{FILE_EXTENSION}", safe_file_stem(&name)))
            .add_filter(FILE_FILTER_NAME, &[FILE_EXTENSION, LEGACY_FILE_EXTENSION])
            .blocking_save_file();
        let Some(path) = picked.and_then(|p| p.into_path().ok()) else {
            return Ok(None);
        };
        let path = with_extension(path);
        ws.export(id, &path)?;
        Ok(Some(path.display().to_string()))
    })
    .await
}

/// Pide al usuario un archivo `.gh0st` y lo importa. `None` si cancela.
#[tauri::command]
#[specta::specta]
pub async fn import_investigation(
    window: WebviewWindow,
    state: State<'_, AppState>,
    dialog_title: String,
) -> Result<Option<InvestigationSummary>, AppError> {
    blocking(&state, move |ws| {
        let picked = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(dialog_title)
            .add_filter(FILE_FILTER_NAME, &[FILE_EXTENSION])
            .blocking_pick_file();
        match picked.and_then(|p| p.into_path().ok()) {
            Some(path) => ws.import(&path).map(Some),
            None => Ok(None),
        }
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn delete_investigation(
    state: State<'_, AppState>,
    id: InvestigationId,
) -> Result<(), AppError> {
    blocking(&state, move |ws| ws.delete(id)).await
}

#[tauri::command]
#[specta::specta]
pub async fn list_notes(
    state: State<'_, AppState>,
    id: InvestigationId,
) -> Result<Vec<Note>, AppError> {
    blocking(&state, move |ws| ws.notes(id)).await
}

#[tauri::command]
#[specta::specta]
pub async fn add_note(
    state: State<'_, AppState>,
    id: InvestigationId,
    body: String,
) -> Result<Note, AppError> {
    blocking(&state, move |ws| ws.add_note(id, &body)).await
}

#[tauri::command]
#[specta::specta]
pub async fn update_note(
    state: State<'_, AppState>,
    id: InvestigationId,
    note_id: Uuid,
    body: String,
) -> Result<Note, AppError> {
    blocking(&state, move |ws| ws.update_note(id, note_id, &body)).await
}

#[tauri::command]
#[specta::specta]
pub async fn delete_note(
    state: State<'_, AppState>,
    id: InvestigationId,
    note_id: Uuid,
) -> Result<(), AppError> {
    blocking(&state, move |ws| ws.delete_note(id, note_id)).await
}

#[tauri::command]
#[specta::specta]
pub async fn list_activity(
    state: State<'_, AppState>,
    id: InvestigationId,
    before: Option<u32>,
    limit: u32,
) -> Result<Vec<ActivityEntry>, AppError> {
    blocking(&state, move |ws| ws.activity(id, before, limit)).await
}

#[tauri::command]
#[specta::specta]
pub async fn verify_activity(
    state: State<'_, AppState>,
    id: InvestigationId,
) -> Result<ChainStatus, AppError> {
    blocking(&state, move |ws| ws.verify_activity(id)).await
}

/// Nombre de archivo sugerido a partir del nombre de la investigación.
pub(crate) fn safe_file_stem(name: &str) -> String {
    let stem: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, ' ' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    let stem = stem.trim();
    if stem.is_empty() {
        "investigacion".to_owned()
    } else {
        stem.to_owned()
    }
}

/// Garantiza la extensión `.gh0st` aunque el usuario la borre en el diálogo.
fn with_extension(path: std::path::PathBuf) -> std::path::PathBuf {
    let has_ext = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(FILE_EXTENSION));
    if has_ext {
        path
    } else {
        path.with_extension(FILE_EXTENSION)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_stem_removes_path_separators_and_reserved_characters() {
        assert_eq!(
            safe_file_stem("ACME / Caso:1 <test>"),
            "ACME _ Caso_1 _test_"
        );
        assert_eq!(safe_file_stem("../../etc"), "______etc");
        assert_eq!(safe_file_stem("   "), "investigacion");
    }

    #[test]
    fn extension_is_enforced() {
        let p = std::path::PathBuf::from("caso");
        assert_eq!(with_extension(p), std::path::PathBuf::from("caso.gh0st"));
        let p = std::path::PathBuf::from("caso.GH0ST");
        assert_eq!(with_extension(p.clone()), p);
    }
}
