//! Actualizaciones de la aplicación.
//!
//! - **Comprobación al arrancar, desactivable**: la ventana principal comprueba una vez por
//!   arranque si el usuario no lo ha desactivado en Settings, y siempre se puede comprobar a mano.
//!   Instalar requiere que el usuario lo confirme.
//! - **Firmadas**: el paquete se verifica con la clave pública minisign de `tauri.conf.json`
//!   antes de instalarse; un paquete sin firma válida se rechaza.
//! - **Misma red que el resto**: la petición sale por el proxy configurado en Settings, o directa
//!   si no hay ninguno (nunca por el proxy del sistema).
//! - **Paquetes gestionados** (AUR): si se compila con `GH0ST_UPDATER_DISABLED`, la
//!   actualización la hace el gestor de paquetes y estos comandos lo indican.
//!
//! La WebView no tiene permisos sobre el plugin: solo estos dos comandos propios.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, State, Url};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::commands::investigations::AppState;
use crate::error::AppError;

/// `true` si esta compilación se actualiza sola (instaladores oficiales). `false` en paquetes
/// de distribuciones, que se actualizan con su gestor.
pub const UPDATER_ENABLED: bool = option_env!("GH0ST_UPDATER_DISABLED").is_none();

/// Actualización encontrada en la última comprobación, a la espera de que el usuario la instale.
#[derive(Default)]
pub struct PendingUpdate(Mutex<Option<Update>>);

#[derive(Debug, Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current_version: String,
    pub version: String,
    /// Fecha de publicación (RFC 3339), si el servidor la indica.
    pub date: Option<String>,
    /// Notas de la versión, como texto.
    pub notes: Option<String>,
}

fn update_error(context: &str, error: &dyn std::error::Error) -> AppError {
    tracing::warn!(%error, context, "actualización");
    AppError::update(context)
}

/// Comprueba si hay una versión nueva. `None` si la instalada es la última.
#[tauri::command]
#[specta::specta]
pub async fn check_for_update(
    app: AppHandle,
    state: State<'_, AppState>,
    pending: State<'_, PendingUpdate>,
) -> Result<Option<UpdateInfo>, AppError> {
    if !UPDATER_ENABLED {
        return Err(AppError::update_managed());
    }
    let engine = Arc::clone(&state.engine);
    let settings = tauri::async_runtime::spawn_blocking(move || engine.network_settings())
        .await
        .map_err(|e| AppError::internal("La operación se interrumpió", &e))??;

    let mut builder = app.updater_builder().timeout(Duration::from_secs(30));
    builder = match settings.proxy_url.as_deref() {
        Some(proxy) => {
            builder.proxy(Url::parse(proxy).map_err(|e| update_error("Proxy no válido", &e))?)
        }
        None => builder.no_proxy(),
    };
    let updater = builder
        .build()
        .map_err(|e| update_error("No se pudo preparar el actualizador", &e))?;
    let update = updater
        .check()
        .await
        .map_err(|e| update_error("No se pudo comprobar si hay actualizaciones", &e))?;

    let info = update.as_ref().map(|u| UpdateInfo {
        current_version: u.current_version.clone(),
        version: u.version.clone(),
        date: u.date.and_then(|d| {
            d.format(&time::format_description::well_known::Rfc3339)
                .ok()
        }),
        notes: u.body.clone(),
    });
    match &info {
        Some(info) => tracing::info!(version = %info.version, "actualización disponible"),
        None => tracing::info!("sin actualizaciones"),
    }
    *pending.0.lock().unwrap_or_else(|e| e.into_inner()) = update;
    Ok(info)
}

/// Descarga, verifica la firma e instala la actualización comprobada. Después reinicia GH0ST
/// (en Windows el instalador cierra la aplicación por sí mismo).
#[tauri::command]
#[specta::specta]
pub async fn install_update(
    app: AppHandle,
    pending: State<'_, PendingUpdate>,
) -> Result<(), AppError> {
    if !UPDATER_ENABLED {
        return Err(AppError::update_managed());
    }
    let update = pending
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| AppError::update("Primero comprueba si hay actualizaciones"))?;
    tracing::info!(version = %update.version, "instalando actualización");
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| update_error("No se pudo instalar la actualización", &e))?;
    app.restart()
}
