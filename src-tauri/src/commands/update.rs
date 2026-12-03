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
//! - **Solo la copia instalada**: un binario sin paquete (compilado a mano, `tauri dev`) no se
//!   actualiza solo. En Linux, con `.deb`/`.rpm` se comprueba antes de instalar que la copia en
//!   ejecución es la del paquete (si no, actualizar el paquete no cambiaría la que el usuario
//!   abre), y después, que el gestor de paquetes tiene la versión nueva; con AppImage, que el
//!   archivo reescrito es el descargado.
//!
//! La WebView no tiene permisos sobre el plugin: solo estos dos comandos propios.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, State, Url};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::commands::investigations::AppState;
use crate::error::AppError;

/// `true` si esta compilación se actualiza sola (instaladores oficiales). `false` en paquetes
/// de distribuciones, que se actualizan con su gestor.
pub const UPDATER_ENABLED: bool = option_env!("GH0ST_UPDATER_DISABLED").is_none();

/// Por qué esta copia no se actualiza sola.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum UpdaterBlock {
    /// Paquete de una distribución (AUR): lo actualiza su gestor.
    Managed,
    /// Binario que no viene de un instalador oficial (compilado a mano o en desarrollo).
    Unpackaged,
}

/// Cómo se instaló esta copia, según la marca que el empaquetador deja en el binario.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Install {
    Windows,
    Deb,
    Rpm,
    /// Ruta del archivo `.AppImage` (variable `APPIMAGE` que pone su runtime).
    AppImage(PathBuf),
    Unpackaged,
}

fn install_kind() -> Install {
    use tauri::utils::config::BundleType;
    match tauri::utils::platform::bundle_type() {
        Some(BundleType::Nsis | BundleType::Msi) => Install::Windows,
        Some(BundleType::Deb) => Install::Deb,
        Some(BundleType::Rpm) => Install::Rpm,
        Some(BundleType::AppImage) => match std::env::var_os("APPIMAGE") {
            Some(path) if !path.is_empty() => Install::AppImage(PathBuf::from(path)),
            _ => Install::Unpackaged,
        },
        _ => Install::Unpackaged,
    }
}

/// `None` si esta copia se puede actualizar sola.
pub fn updater_block() -> Option<UpdaterBlock> {
    if !UPDATER_ENABLED {
        Some(UpdaterBlock::Managed)
    } else if install_kind() == Install::Unpackaged {
        Some(UpdaterBlock::Unpackaged)
    } else {
        None
    }
}

fn ensure_updatable() -> Result<Install, AppError> {
    match updater_block() {
        Some(UpdaterBlock::Managed) => Err(AppError::update_managed()),
        Some(UpdaterBlock::Unpackaged) => {
            Err(AppError::update("Esta copia no viene de un instalador"))
        }
        None => Ok(install_kind()),
    }
}

/// Ruta donde los paquetes `.deb` y `.rpm` instalan el ejecutable.
const PACKAGED_BINARY: &str = "/usr/bin/gh0st";
/// Nombre del paquete en dpkg y rpm.
const PACKAGE_NAME: &str = "gh0st";

/// `true` si la copia en ejecución es el ejecutable que instala el paquete.
fn is_packaged_copy(running: &Path, packaged: &Path) -> bool {
    let packaged = packaged
        .canonicalize()
        .unwrap_or_else(|_| packaged.to_path_buf());
    running == packaged
}

/// Versión de `gh0st` que tiene registrada el gestor de paquetes, si la tiene.
fn installed_package_version(install: &Install) -> Option<String> {
    let output = match install {
        Install::Deb => Command::new("dpkg-query")
            .args(["-W", "-f=${Version}", PACKAGE_NAME])
            .output(),
        Install::Rpm => Command::new("rpm")
            .args(["-q", "--qf", "%{VERSION}", PACKAGE_NAME])
            .output(),
        _ => return None,
    }
    .ok()?;
    output
        .status
        .success()
        .then(|| package_version(&String::from_utf8_lossy(&output.stdout)))
}

/// Versión sin época ni revisión del paquete (`1:0.1.2-1` → `0.1.2`).
fn package_version(raw: &str) -> String {
    let raw = raw.trim();
    let raw = raw.split_once(':').map_or(raw, |(_, v)| v);
    raw.split_once('-').map_or(raw, |(v, _)| v).to_owned()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Antes de instalar: con `.deb`/`.rpm`, la copia que se ejecuta tiene que ser la del paquete.
fn check_before_install(install: &Install) -> Result<(), AppError> {
    if matches!(install, Install::Deb | Install::Rpm) {
        let running = tauri::utils::platform::current_exe()
            .map_err(|e| update_error("No se pudo localizar el ejecutable", &e))?;
        if !is_packaged_copy(&running, Path::new(PACKAGED_BINARY)) {
            tracing::warn!(running = %running.display(), "la copia en ejecución no es la del paquete");
            return Err(AppError::update_other_copy(&running));
        }
    }
    Ok(())
}

/// Después de instalar: la versión nueva tiene que haber quedado donde se abrirá la próxima vez.
fn check_after_install(install: &Install, version: &str, bytes: &[u8]) -> Result<(), AppError> {
    let applied = match install {
        Install::Deb | Install::Rpm => {
            let installed = installed_package_version(install);
            tracing::info!(
                ?installed,
                expected = version,
                "versión del paquete tras instalar"
            );
            installed.as_deref() == Some(version)
        }
        Install::AppImage(path) => match std::fs::read(path) {
            Ok(written) => sha256(&written) == sha256(bytes),
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "no se pudo leer el AppImage");
                false
            }
        },
        Install::Windows | Install::Unpackaged => true,
    };
    if applied {
        Ok(())
    } else {
        Err(AppError::update_not_applied(version))
    }
}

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
    ensure_updatable()?;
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

/// Descarga, verifica la firma e instala la actualización comprobada, comprueba que quedó
/// instalada y reinicia GH0ST (en Windows el instalador cierra la aplicación por sí mismo).
#[tauri::command]
#[specta::specta]
pub async fn install_update(
    app: AppHandle,
    pending: State<'_, PendingUpdate>,
) -> Result<(), AppError> {
    let install = ensure_updatable()?;
    let update = pending
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| AppError::update("Primero comprueba si hay actualizaciones"))?;
    if let Err(error) = check_before_install(&install) {
        // La actualización sigue disponible: el usuario puede abrir la copia correcta y repetir.
        *pending.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(update);
        return Err(error);
    }
    tracing::info!(version = %update.version, ?install, "instalando actualización");
    let bytes = update
        .download(|_, _| {}, || {})
        .await
        .map_err(|e| update_error("No se pudo descargar la actualización", &e))?;
    let version = update.version.clone();
    // Instalar puede esperar a la contraseña del administrador (pkexec): fuera del hilo async.
    tauri::async_runtime::spawn_blocking(move || {
        update
            .install(&bytes)
            .map_err(|e| update_error("No se pudo instalar la actualización", &e))?;
        check_after_install(&install, &version, &bytes)
    })
    .await
    .map_err(|e| AppError::internal("La operación se interrumpió", &e))??;
    tracing::info!("actualización instalada");
    app.restart()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_versions_drop_epoch_and_revision() {
        assert_eq!(package_version("0.1.2"), "0.1.2");
        assert_eq!(package_version("0.1.2-1\n"), "0.1.2");
        assert_eq!(package_version("1:0.1.2-3"), "0.1.2");
    }

    #[test]
    fn only_the_packaged_binary_counts_as_the_installed_copy() {
        let dir = tempfile::tempdir().unwrap();
        let packaged = dir.path().join("gh0st");
        std::fs::write(&packaged, b"bin").unwrap();
        let packaged = packaged.canonicalize().unwrap();
        assert!(is_packaged_copy(&packaged, &packaged));
        let other = dir.path().join("copy").join("gh0st");
        assert!(!is_packaged_copy(&other, &packaged));
    }

    #[test]
    fn an_appimage_counts_as_updated_only_if_the_file_is_the_download() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("GH0ST.AppImage");
        std::fs::write(&path, b"new").unwrap();
        let install = Install::AppImage(path.clone());
        assert!(check_after_install(&install, "0.1.2", b"new").is_ok());
        let error = check_after_install(&install, "0.1.2", b"other").unwrap_err();
        assert_eq!(error.code, crate::error::ErrorCode::UpdateNotApplied);
        assert_eq!(error.detail.as_deref(), Some("0.1.2"));
    }

    #[test]
    fn a_test_binary_is_not_an_updatable_copy() {
        // El binario de pruebas no lleva marca de empaquetador.
        assert_eq!(install_kind(), Install::Unpackaged);
        assert!(updater_block().is_some());
    }
}
