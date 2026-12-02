//! Configuración de red (Settings → Red).

use serde::{Deserialize, Serialize};

/// Resolvedor de DNS sobre HTTPS. Las consultas DNS nunca salen en claro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum DohProvider {
    #[default]
    Cloudflare,
    Quad9,
    Google,
}

impl DohProvider {
    pub const fn endpoint(self) -> &'static str {
        match self {
            Self::Cloudflare => "https://cloudflare-dns.com/dns-query",
            Self::Quad9 => "https://dns.quad9.net/dns-query",
            Self::Google => "https://dns.google/dns-query",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Quad9 => "quad9",
            Self::Google => "google",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct NetworkSettings {
    pub doh_provider: DohProvider,
    /// `socks5h://host:puerto`, `socks5://…`, `http://…` o `https://…`. `None` = conexión directa.
    pub proxy_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum ProxyError {
    #[error("URL de proxy no válida")]
    InvalidUrl,
    #[error("esquema de proxy no soportado (usa socks5h, socks5, http o https)")]
    UnsupportedScheme,
}

impl NetworkSettings {
    /// Normaliza: un proxy vacío equivale a conexión directa. Valida el esquema.
    pub fn validated(mut self) -> Result<Self, ProxyError> {
        self.proxy_url = self
            .proxy_url
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        if let Some(proxy) = &self.proxy_url {
            let url = url::Url::parse(proxy).map_err(|_| ProxyError::InvalidUrl)?;
            if !matches!(url.scheme(), "socks5h" | "socks5" | "http" | "https") {
                return Err(ProxyError::UnsupportedScheme);
            }
            if url.host_str().is_none_or(str::is_empty) {
                return Err(ProxyError::InvalidUrl);
            }
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_proxy(proxy: &str) -> NetworkSettings {
        NetworkSettings {
            proxy_url: Some(proxy.into()),
            ..Default::default()
        }
    }

    #[test]
    fn empty_proxy_means_direct_connection() {
        assert_eq!(with_proxy("  ").validated().map(|s| s.proxy_url), Ok(None));
    }

    #[test]
    fn accepts_supported_schemes() {
        assert!(with_proxy("socks5h://127.0.0.1:9050").validated().is_ok());
        assert!(with_proxy("http://proxy.local:3128").validated().is_ok());
    }

    #[test]
    fn rejects_bad_proxies() {
        assert_eq!(
            with_proxy("ftp://x:21").validated(),
            Err(ProxyError::UnsupportedScheme)
        );
        assert_eq!(
            with_proxy("not a url").validated(),
            Err(ProxyError::InvalidUrl)
        );
    }
}
