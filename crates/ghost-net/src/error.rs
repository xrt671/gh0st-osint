/// Fallo de red. Los mensajes no incluyen credenciales del proxy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetError {
    #[error("operación cancelada")]
    Cancelled,
    #[error("tiempo de espera agotado")]
    Timeout,
    #[error("no se pudo conectar: {0}")]
    Connect(String),
    #[error("el servicio respondió con HTTP {status}")]
    Http { status: u16 },
    #[error("la respuesta supera el límite de {limit} bytes")]
    TooLarge { limit: usize },
    #[error("respuesta no válida: {0}")]
    InvalidResponse(String),
    #[error("configuración de red no válida: {0}")]
    Config(String),
    #[error("{0} no puede usarse a través del proxy configurado; no se ha enviado la consulta")]
    ProxyUnsupported(&'static str),
    #[error("error de red: {0}")]
    Other(String),
}

impl NetError {
    /// Código estable para la interfaz.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Connect(_) => "connect",
            Self::Http { .. } => "http_status",
            Self::TooLarge { .. } => "too_large",
            Self::InvalidResponse(_) => "invalid_response",
            Self::Config(_) => "config",
            Self::ProxyUnsupported(_) => "proxy_unsupported",
            Self::Other(_) => "network",
        }
    }

    pub(crate) fn from_reqwest(error: &reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else if error.is_connect() {
            // Sin URL: podría contener credenciales del proxy.
            Self::Connect(root_cause(error))
        } else {
            Self::Other(root_cause(error))
        }
    }

    pub(crate) const fn is_transient(&self) -> bool {
        match self {
            Self::Timeout | Self::Connect(_) => true,
            Self::Http { status } => *status == 429 || *status >= 500,
            _ => false,
        }
    }
}

fn root_cause(error: &(dyn std::error::Error + 'static)) -> String {
    let mut current = error;
    while let Some(source) = current.source() {
        current = source;
    }
    current.to_string()
}
