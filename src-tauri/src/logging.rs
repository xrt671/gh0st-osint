//! Logging estructurado.
//!
//! - Archivo: JSON por líneas, rotación diaria, 14 días de retención, en el directorio de logs
//!   de la aplicación.
//! - Desarrollo: además, salida legible por stderr.
//! - Nivel configurable con la variable de entorno `GH0ST_LOG` (sintaxis de `EnvFilter`).

use std::path::Path;

use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, fmt};

const RETAINED_LOG_FILES: usize = 14;

#[derive(Debug, thiserror::Error)]
pub enum LogInitError {
    #[error("no se pudo crear el directorio de logs: {0}")]
    CreateDir(#[source] std::io::Error),
    #[error("no se pudo abrir el archivo de log: {0}")]
    Appender(#[from] tracing_appender::rolling::InitError),
    #[error("el sistema de logging ya estaba inicializado: {0}")]
    AlreadyInitialized(#[from] tracing_subscriber::util::TryInitError),
}

fn default_filter() -> EnvFilter {
    if cfg!(debug_assertions) {
        EnvFilter::new("info,ghost_app_lib=debug")
    } else {
        EnvFilter::new("info")
    }
}

pub fn init(log_dir: &Path) -> Result<WorkerGuard, LogInitError> {
    std::fs::create_dir_all(log_dir).map_err(LogInitError::CreateDir)?;

    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("ghost")
        .filename_suffix("log.jsonl")
        .max_log_files(RETAINED_LOG_FILES)
        .build(log_dir)?;
    let (writer, guard) = tracing_appender::non_blocking(appender);

    let filter = EnvFilter::try_from_env("GH0ST_LOG").unwrap_or_else(|_| default_filter());
    let file_layer = fmt::layer()
        .json()
        .with_current_span(true)
        .with_writer(writer);
    let console_layer = cfg!(debug_assertions).then(|| fmt::layer().with_writer(std::io::stderr));

    tracing_subscriber::registry()
        .with(filter)
        .with(file_layer)
        .with(console_layer)
        .try_init()?;

    install_panic_hook();
    Ok(guard)
}

/// Registra los pánicos en el log antes de delegar en el comportamiento por defecto.
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!(panic = %info, "pánico no controlado");
        default_hook(info);
    }));
}
