//! Error que cruza la frontera IPC.
//!
//! La UI recibe siempre `{ code, message, field }`. `code` es estable y la UI lo traduce;
//! `message` es un texto de respaldo. Los detalles internos se registran en el log y no se
//! envían a la WebView.

use ghost_core::entity::CanonicalError;
use ghost_engine::EngineError;
use ghost_store::StoreError;
use serde::Serialize;

/// Códigos de error estables expuestos a la interfaz.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Fallo interno inesperado. El detalle está en el log.
    Internal,
    /// Un campo no supera la validación; `field` indica cuál.
    InvalidInput,
    NotFound,
    AlreadyExists,
    /// El catálogo conoce la investigación, pero su archivo no está en disco.
    FileMissing,
    /// El archivo no es una investigación GH0ST.
    IncompatibleFile,
    /// El archivo procede de una versión más reciente de GH0ST.
    NewerSchema,
    /// Se intentó exportar sobre el propio archivo de la investigación.
    SameFile,
    /// El archivo está dañado.
    Corrupt,
    /// Fallo de red mostrado al usuario (p. ej. una descarga). El mensaje no lleva credenciales.
    Network,
    /// La base de geolocalización no se pudo descargar, importar o cargar.
    GeoDatabase,
    /// El llavero del sistema no está disponible o falló.
    Secrets,
    /// No se pudo comprobar, descargar o verificar una actualización.
    Update,
    /// Esta instalación se actualiza con el gestor de paquetes del sistema (p. ej. AUR).
    UpdateManaged,
    /// La copia de GH0ST en ejecución no es la que instaló el paquete: actualizar el paquete no
    /// cambiaría la que el usuario abre. `detail` lleva la ruta en ejecución.
    UpdateOtherCopy,
    /// El instalador terminó, pero la versión instalada no es la nueva.
    UpdateNotApplied,
}

#[derive(Debug, Clone, Serialize, specta::Type, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("{message}")]
pub struct AppError {
    pub code: ErrorCode,
    pub message: String,
    /// Campo afectado cuando `code` es `invalid_input`.
    pub field: Option<String>,
    /// Motivo de validación (`empty`, `too_long`, `control_characters`).
    pub reason: Option<String>,
    /// Dato para el mensaje traducido (p. ej. una ruta), sin información sensible.
    pub detail: Option<String>,
}

impl AppError {
    fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            field: None,
            reason: None,
            detail: None,
        }
    }

    pub fn internal(context: &str, error: &dyn std::error::Error) -> Self {
        tracing::error!(%error, context, "error interno");
        Self::new(
            ErrorCode::Internal,
            format!("{context}. Consulta el registro de la aplicación para más detalles."),
        )
    }

    pub fn update(message: &str) -> Self {
        Self::new(ErrorCode::Update, message)
    }

    pub fn update_other_copy(running: &std::path::Path) -> Self {
        let mut error = Self::new(
            ErrorCode::UpdateOtherCopy,
            format!(
                "GH0ST se está ejecutando desde {}, que no es la copia instalada por el paquete",
                running.display()
            ),
        );
        error.detail = Some(running.display().to_string());
        error
    }

    pub fn update_not_applied(expected: &str) -> Self {
        let mut error = Self::new(
            ErrorCode::UpdateNotApplied,
            format!("La versión {expected} no quedó instalada"),
        );
        error.detail = Some(expected.to_owned());
        error
    }

    pub fn update_managed() -> Self {
        Self::new(
            ErrorCode::UpdateManaged,
            "Esta instalación se actualiza con el gestor de paquetes del sistema",
        )
    }

    pub(crate) fn invalid(field: &str, reason: impl Serialize, message: String) -> Self {
        let reason = serde_json::to_value(reason)
            .ok()
            .and_then(|r| r.as_str().map(str::to_owned));
        Self {
            code: ErrorCode::InvalidInput,
            message,
            field: Some(field.to_owned()),
            reason,
            detail: None,
        }
    }

    pub fn invalid_domain(error: CanonicalError) -> Self {
        Self::invalid("domain", error, error.to_string())
    }

    pub fn invalid_field(field: &str, error: CanonicalError) -> Self {
        Self::invalid(field, error, error.to_string())
    }

    pub fn invalid_ip(error: CanonicalError) -> Self {
        Self::invalid("ip", error, error.to_string())
    }
}

impl From<EngineError> for AppError {
    fn from(error: EngineError) -> Self {
        match error {
            EngineError::InvalidInput(e) => Self::invalid_domain(e),
            EngineError::InvalidIp(e) => Self::invalid_ip(e),
            EngineError::GeoDatabase(_) => {
                tracing::warn!(%error, "base de geolocalización");
                Self::new(ErrorCode::GeoDatabase, error.to_string())
            }
            EngineError::Net(ref e) => {
                tracing::warn!(%e, "error de red");
                Self::new(ErrorCode::Network, e.to_string())
            }
            EngineError::InvalidEmail(e) => Self::invalid("email", e, e.to_string()),
            EngineError::InvalidPassword => {
                Self::invalid("password", "invalid_password", error.to_string())
            }
            EngineError::UnknownSecret => Self::invalid("key", "unknown_secret", error.to_string()),
            EngineError::Secrets(ghost_secrets::SecretError::Invalid(_)) => {
                Self::invalid("apiKey", "invalid_api_key", error.to_string())
            }
            EngineError::Secrets(ref e) => {
                tracing::warn!(%e, "llavero del sistema");
                Self::new(ErrorCode::Secrets, error.to_string())
            }
            EngineError::InvalidPort => Self::invalid("port", "invalid_port", error.to_string()),
            EngineError::InvalidLei => Self::invalid("lei", "invalid_lei", error.to_string()),
            EngineError::InvalidQuery => Self::invalid("query", "invalid_query", error.to_string()),
            EngineError::TooManyFiles(_) => Self::invalid("files", "too_many", error.to_string()),
            EngineError::CustomSource(e) => Self::invalid(e.field(), e, e.to_string()),
            EngineError::NothingToDo => Self::invalid("sources", "empty", error.to_string()),
            EngineError::NotExpandable => {
                Self::invalid("module", "not_expandable", error.to_string())
            }
            EngineError::Proxy(e) => Self::invalid("proxyUrl", e, e.to_string()),
            EngineError::Store(e) => Self::from(e),
            EngineError::Report(_) => Self::internal("No se pudo generar el informe", &error),
            EngineError::Internal(_) => Self::internal("Error del motor", &error),
        }
    }
}

impl From<StoreError> for AppError {
    fn from(error: StoreError) -> Self {
        let message = error.to_string();
        match error {
            StoreError::Validation(v) => {
                let reason = serde_json::to_value(v.reason)
                    .ok()
                    .and_then(|r| r.as_str().map(str::to_owned));
                Self {
                    code: ErrorCode::InvalidInput,
                    message,
                    field: Some(v.field.to_owned()),
                    reason,
                    detail: None,
                }
            }
            StoreError::InvalidViewState => Self::invalid("state", "invalid", message),
            StoreError::NotFound(_)
            | StoreError::NoteNotFound(_)
            | StoreError::EntityNotFound(_)
            | StoreError::RelationshipNotFound(_) => Self::new(ErrorCode::NotFound, message),
            StoreError::AlreadyExists(_) => Self::new(ErrorCode::AlreadyExists, message),
            StoreError::FileMissing(_) => Self::new(ErrorCode::FileMissing, message),
            StoreError::IncompatibleFile(_) => Self::new(ErrorCode::IncompatibleFile, message),
            StoreError::NewerSchema => Self::new(ErrorCode::NewerSchema, message),
            StoreError::SameFile => Self::new(ErrorCode::SameFile, message),
            StoreError::Corrupt(_) => {
                tracing::error!(%error, "archivo de investigación dañado");
                Self::new(ErrorCode::Corrupt, message)
            }
            StoreError::Sqlite(_) | StoreError::Migration(_) | StoreError::Io(_) => {
                Self::internal("Error de almacenamiento", &error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghost_core::investigation::NAME_RULE;

    #[test]
    fn serializes_with_stable_code() {
        let error = AppError::new(ErrorCode::NotFound, "no existe");
        let json = serde_json::to_value(&error).ok();
        assert_eq!(
            json,
            Some(serde_json::json!({
                "code": "not_found", "message": "no existe", "field": null, "reason": null,
                "detail": null
            }))
        );
    }

    #[test]
    fn validation_errors_carry_field_and_reason() {
        let validation = NAME_RULE.apply("").err().map(StoreError::Validation);
        let error = validation.map(AppError::from);
        assert_eq!(
            error.as_ref().map(|e| e.code),
            Some(ErrorCode::InvalidInput)
        );
        assert_eq!(
            error.as_ref().and_then(|e| e.field.as_deref()),
            Some("name")
        );
        assert_eq!(
            error.as_ref().and_then(|e| e.reason.as_deref()),
            Some("empty")
        );
    }

    #[test]
    fn storage_errors_do_not_leak_details() {
        let io = std::io::Error::other("C:/ruta/secreta");
        let error = AppError::from(StoreError::Io(io));
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(!error.message.contains("secreta"));
    }
}
