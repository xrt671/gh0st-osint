/// Fallo de red. Los mensajes no incluyen credenciales del proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    Cancelled,
    Timeout,
    Connect(String),
    Http { status: u16 },
    TooLarge { limit: usize },
    InvalidResponse(String),
    Config(String),
    ProxyUnsupported(&'static str),
    Other(String),
}

/// Mensaje en el idioma de la interfaz (`ghost_core::lang`).
impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use ghost_core::tr;
        let text = match self {
            Self::Cancelled => tr!("operación cancelada", "operation cancelled"),
            Self::Timeout => tr!("tiempo de espera agotado", "timed out"),
            Self::Connect(e) => tr!("no se pudo conectar: {e}", "could not connect: {e}"),
            Self::Http { status } => tr!(
                "el servicio respondió con HTTP {status}",
                "the service answered HTTP {status}"
            ),
            Self::TooLarge { limit } => tr!(
                "la respuesta supera el límite de {limit} bytes",
                "the response exceeds the {limit}-byte limit"
            ),
            Self::InvalidResponse(e) => tr!("respuesta no válida: {e}", "invalid response: {e}"),
            Self::Config(e) => tr!(
                "configuración de red no válida: {e}",
                "invalid network settings: {e}"
            ),
            Self::ProxyUnsupported(what) => tr!(
                "{what} no puede usarse a través del proxy configurado; no se ha enviado la consulta",
                "{what} cannot be used through the configured proxy; the query was not sent"
            ),
            Self::Other(e) => tr!("error de red: {e}", "network error: {e}"),
        };
        f.write_str(&text)
    }
}

impl std::error::Error for NetError {}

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
