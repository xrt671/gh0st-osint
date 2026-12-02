//! Información de la aplicación y del entorno de ejecución.

use serde::Serialize;
use tauri::{AppHandle, Manager};

use crate::error::AppError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum BuildProfile {
    Debug,
    Release,
}

#[derive(Debug, Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub build_profile: BuildProfile,
    pub os: String,
    pub arch: String,
    pub data_dir: String,
    pub log_dir: String,
    /// `false` en paquetes de distribuciones (AUR), que se actualizan con su gestor.
    pub updater_enabled: bool,
}

#[tauri::command]
#[specta::specta]
pub fn app_info(app: AppHandle) -> Result<AppInfo, AppError> {
    let paths = app.path();
    let data_dir = paths
        .app_data_dir()
        .map_err(|e| AppError::internal("No se pudo resolver el directorio de datos", &e))?;
    let log_dir = paths
        .app_log_dir()
        .map_err(|e| AppError::internal("No se pudo resolver el directorio de logs", &e))?;
    let package = app.package_info();

    Ok(AppInfo {
        name: package.name.clone(),
        version: package.version.to_string(),
        build_profile: if cfg!(debug_assertions) {
            BuildProfile::Debug
        } else {
            BuildProfile::Release
        },
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        data_dir: data_dir.display().to_string(),
        log_dir: log_dir.display().to_string(),
        updater_enabled: crate::commands::update::UPDATER_ENABLED,
    })
}
