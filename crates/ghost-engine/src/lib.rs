//! Motor de GH0ST.
//!
//! Orquesta los módulos de inteligencia: aplica la política OPSEC de la investigación, ejecuta
//! las fuentes (con alternativas cuando una falla), guarda cada resultado con su procedencia e
//! informa del progreso. Toda tarea es cancelable.

mod certificate;
mod custom;
mod domain;
mod email;
mod expand;
mod geo;
mod ip;
mod jobs;
mod metadata;
mod organization;
mod report;
mod runner;
mod threat;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use ghost_core::entity::CanonicalError;
use ghost_core::settings::{NetworkSettings, ProxyError};
use ghost_net::{CancellationToken, Net, NetError};
use ghost_secrets::{KeyringStore, SecretKey, SecretStore};
use ghost_store::{StoreError, Workspace};
use uuid::Uuid;

pub use certificate::CertificateRequest;
pub use custom::CustomSourceStatus;
pub use domain::DomainRequest;
pub use email::{EmailRequest, PasswordExposure, parse_target as parse_email_target};
pub use expand::{ExpansionBlock, ExpansionModule, ExpansionOption, modules_for};
pub use geo::GeoDbStatus;
pub use ip::IpRequest;
pub use jobs::{JobEvent, JobSummary, SkipReason, Step, StepOutcome, StepReport};
pub use metadata::{
    MAX_FILES as MAX_METADATA_FILES, MetadataFileResult, MetadataProgress,
    WORKER_ARG as METADATA_WORKER_ARG, metadata_worker_main,
};
pub use organization::{OrganizationCandidate, OrganizationRequest};
pub use report::{Classification, GeneratedReport, ReportFormat, ReportRequest};
pub use threat::{ThreatRequest, parse_indicator as parse_threat_indicator};

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("entrada no válida: {0}")]
    InvalidInput(#[from] CanonicalError),
    #[error("dirección IP no válida: {0}")]
    InvalidIp(CanonicalError),
    #[error("dirección de correo no válida: {0}")]
    InvalidEmail(CanonicalError),
    #[error("contraseña vacía o demasiado larga")]
    InvalidPassword,
    #[error("clave de API desconocida")]
    UnknownSecret,
    #[error(transparent)]
    Secrets(#[from] ghost_secrets::SecretError),
    #[error("base de geolocalización: {0}")]
    GeoDatabase(String),
    #[error("LEI no válido (20 caracteres con dígitos de control ISO 17442)")]
    InvalidLei,
    #[error("búsqueda vacía, demasiado corta o demasiado larga")]
    InvalidQuery,
    #[error("demasiados archivos: como máximo {0} por lote")]
    TooManyFiles(usize),
    #[error("ningún módulo acepta esta entidad")]
    NotExpandable,
    #[error("fuente personalizada: {0}")]
    CustomSource(#[from] ghost_core::custom_source::CustomSourceError),
    #[error("no se ha seleccionado ninguna fuente")]
    NothingToDo,
    #[error("puerto no válido (1–65535)")]
    InvalidPort,
    #[error("configuración de proxy no válida: {0}")]
    Proxy(#[from] ProxyError),
    #[error(transparent)]
    Net(#[from] NetError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("no se pudo generar el informe: {0}")]
    Report(String),
    #[error("error interno: {0}")]
    Internal(String),
}

#[derive(Debug)]
pub struct Engine {
    workspace: Arc<Workspace>,
    net: RwLock<Arc<Net>>,
    user_agent: String,
    jobs: Mutex<HashMap<Uuid, CancellationToken>>,
    /// Base de geolocalización cargada bajo demanda (ver `geo.rs`).
    geo: Mutex<Option<Arc<ghost_sources::geo::GeoDatabase>>>,
    /// Serializa la instalación de bases de geolocalización.
    geo_install: tokio::sync::Mutex<()>,
    /// Claves de API (llavero del sistema).
    secrets: Arc<dyn SecretStore>,
    /// Ejecutable que analiza metadatos en un subproceso aislado (`None`: en este proceso).
    metadata_worker: Option<PathBuf>,
    /// Serializa los cambios en las fuentes personalizadas (leer, modificar y guardar).
    custom_lock: Mutex<()>,
}

/// Estado de una clave de API. Nunca incluye el valor.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyStatus {
    /// Código estable (`hibp_api_key`).
    pub key: String,
    pub configured: bool,
    /// Error del llavero, si no se pudo consultar.
    pub error: Option<String>,
}

impl Engine {
    /// `user_agent` debe ser genérico: no incluye datos del usuario.
    pub fn new(workspace: Arc<Workspace>, user_agent: &str) -> Result<Self, EngineError> {
        let settings = workspace.network_settings()?;
        let net = Net::new(&settings, user_agent)?;
        Ok(Self {
            workspace,
            net: RwLock::new(Arc::new(net)),
            user_agent: user_agent.to_owned(),
            jobs: Mutex::new(HashMap::new()),
            geo: Mutex::new(None),
            geo_install: tokio::sync::Mutex::new(()),
            secrets: Arc::new(KeyringStore),
            metadata_worker: None,
            custom_lock: Mutex::new(()),
        })
    }

    /// Analiza los metadatos en subprocesos aislados lanzando `worker` con
    /// [`METADATA_WORKER_ARG`]. Sin esto, el análisis se hace en el propio proceso.
    #[must_use]
    pub fn with_metadata_worker(mut self, worker: PathBuf) -> Self {
        self.metadata_worker = Some(worker);
        self
    }

    /// Sustituye el almacén de secretos (pruebas).
    #[must_use]
    pub fn with_secret_store(mut self, store: Arc<dyn SecretStore>) -> Self {
        self.secrets = store;
        self
    }

    /// Lee un secreto fuera del runtime asíncrono (el llavero puede bloquear).
    pub(crate) async fn secret(&self, key: SecretKey) -> Result<Option<String>, EngineError> {
        let store = Arc::clone(&self.secrets);
        tokio::task::spawn_blocking(move || store.get(key))
            .await
            .map_err(|e| EngineError::Internal(e.to_string()))?
            .map_err(EngineError::from)
    }

    /// Qué claves de API están configuradas.
    pub fn api_key_status(&self) -> Vec<ApiKeyStatus> {
        SecretKey::ALL
            .into_iter()
            .map(|key| match self.secrets.is_set(key) {
                Ok(configured) => ApiKeyStatus {
                    key: key.code().into_owned(),
                    configured,
                    error: None,
                },
                Err(error) => ApiKeyStatus {
                    key: key.code().into_owned(),
                    configured: false,
                    error: Some(error.to_string()),
                },
            })
            .collect()
    }

    pub fn set_api_key(&self, key: &str, value: &str) -> Result<(), EngineError> {
        let key = SecretKey::parse(key).ok_or(EngineError::UnknownSecret)?;
        Ok(self.secrets.set(key, value)?)
    }

    pub fn delete_api_key(&self, key: &str) -> Result<(), EngineError> {
        let key = SecretKey::parse(key).ok_or(EngineError::UnknownSecret)?;
        Ok(self.secrets.delete(key)?)
    }

    pub fn workspace(&self) -> &Arc<Workspace> {
        &self.workspace
    }

    pub fn network_settings(&self) -> Result<NetworkSettings, EngineError> {
        Ok(self.workspace.network_settings()?)
    }

    /// Valida, guarda y aplica la configuración de red. Las tareas en curso terminan con la
    /// configuración con la que empezaron.
    pub fn set_network_settings(
        &self,
        settings: NetworkSettings,
    ) -> Result<NetworkSettings, EngineError> {
        let settings = settings.validated()?;
        let net = Net::new(&settings, &self.user_agent)?;
        self.workspace.set_network_settings(&settings)?;
        *self
            .net
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(net);
        tracing::info!(
            doh = settings.doh_provider.as_str(),
            proxy = settings.proxy_url.is_some(),
            "configuración de red aplicada"
        );
        Ok(settings)
    }

    fn net(&self) -> Arc<Net> {
        Arc::clone(
            &self
                .net
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Solicita la cancelación de una tarea. Devuelve `false` si ya no está en curso.
    pub fn cancel(&self, job: Uuid) -> bool {
        let jobs = self
            .jobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        jobs.get(&job).map(CancellationToken::cancel).is_some()
    }

    fn register_job(&self) -> (Uuid, CancellationToken) {
        let id = Uuid::now_v7();
        let token = CancellationToken::new();
        self.jobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, token.clone());
        (id, token)
    }

    fn unregister_job(&self, job: Uuid) {
        self.jobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&job);
    }
}

/// Ejecuta una operación bloqueante del almacenamiento fuera del runtime asíncrono.
pub(crate) async fn blocking<T, F>(workspace: &Arc<Workspace>, op: F) -> Result<T, EngineError>
where
    T: Send + 'static,
    F: FnOnce(&Workspace) -> Result<T, StoreError> + Send + 'static,
{
    let workspace = Arc::clone(workspace);
    tokio::task::spawn_blocking(move || op(&workspace))
        .await
        .map_err(|e| EngineError::Internal(e.to_string()))?
        .map_err(EngineError::from)
}
