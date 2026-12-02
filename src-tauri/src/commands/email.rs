//! Email Intelligence, comprobación de contraseñas y claves de API.

use std::sync::Arc;

use ghost_core::InvestigationId;
use ghost_engine::{ApiKeyStatus, EmailRequest, JobEvent, JobSummary, PasswordExposure};
use ghost_store::email_views::EmailView;
use ghost_store::views::InvestigatedTarget;
use tauri::State;
use tauri::ipc::Channel;

use crate::commands::investigations::AppState;
use crate::error::AppError;

async fn blocking<T, F>(state: &State<'_, AppState>, op: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce(&ghost_engine::Engine) -> Result<T, AppError> + Send + 'static,
{
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || op(&engine))
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))?
}

/// Investiga una dirección de correo o la configuración de correo de un dominio.
#[tauri::command]
#[specta::specta]
pub async fn run_email_lookup(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    target: String,
    request: EmailRequest,
    on_event: Channel<JobEvent>,
) -> Result<JobSummary, AppError> {
    let engine = Arc::clone(&state.engine);
    engine
        .run_email(investigation_id, &target, request, move |event| {
            if let Err(error) = on_event.send(event) {
                tracing::warn!(%error, "no se pudo enviar un evento de progreso a la interfaz");
            }
        })
        .await
        .map_err(AppError::from)
}

#[tauri::command]
#[specta::specta]
pub async fn get_email_view(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
    target: String,
) -> Result<EmailView, AppError> {
    let canonical = ghost_engine::parse_email_target(&target)?
        .canonical()
        .to_owned();
    blocking(&state, move |e| {
        Ok(e.workspace().email_view(investigation_id, &canonical)?)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn list_email_targets(
    state: State<'_, AppState>,
    investigation_id: InvestigationId,
) -> Result<Vec<InvestigatedTarget>, AppError> {
    blocking(&state, move |e| {
        Ok(e.workspace().investigated(investigation_id, "email")?)
    })
    .await
}

/// Pwned Passwords por k-anonymity. La contraseña no se registra ni se guarda.
#[tauri::command]
#[specta::specta]
pub async fn check_pwned_password(
    state: State<'_, AppState>,
    password: String,
) -> Result<PasswordExposure, AppError> {
    let engine = Arc::clone(&state.engine);
    engine
        .check_pwned_password(password)
        .await
        .map_err(AppError::from)
}

/// Qué claves de API están configuradas (nunca sus valores).
#[tauri::command]
#[specta::specta]
pub async fn get_api_keys(state: State<'_, AppState>) -> Result<Vec<ApiKeyStatus>, AppError> {
    blocking(&state, |e| Ok(e.api_key_status())).await
}

#[tauri::command]
#[specta::specta]
pub async fn set_api_key(
    state: State<'_, AppState>,
    key: String,
    value: String,
) -> Result<Vec<ApiKeyStatus>, AppError> {
    blocking(&state, move |e| {
        e.set_api_key(&key, &value)?;
        Ok(e.api_key_status())
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn delete_api_key(
    state: State<'_, AppState>,
    key: String,
) -> Result<Vec<ApiKeyStatus>, AppError> {
    blocking(&state, move |e| {
        e.delete_api_key(&key)?;
        Ok(e.api_key_status())
    })
    .await
}
