use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use ghost_core::settings::NetworkSettings;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::NetError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 5;

/// Cómo hacer una petición concreta.
#[derive(Clone)]
pub struct RequestSpec<'a> {
    /// Clave del limitador de frecuencia (normalmente el id de la fuente).
    pub rate_key: &'static str,
    pub url: &'a str,
    pub accept: &'static str,
    /// Cuerpo y tipo de contenido para POST. `None` = GET.
    pub body: Option<(&'static str, Vec<u8>)>,
    pub max_bytes: usize,
    pub timeout: Duration,
    /// Reintentos adicionales ante fallos transitorios.
    pub retries: u8,
    /// Intervalo mínimo entre peticiones con la misma `rate_key`.
    pub min_interval: Duration,
    /// Cabeceras adicionales (p. ej. una clave de API). No se registran en ningún sitio.
    pub headers: &'a [(&'static str, &'a str)],
}

/// Sin los valores de las cabeceras: pueden llevar claves de API.
impl std::fmt::Debug for RequestSpec<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestSpec")
            .field("rate_key", &self.rate_key)
            .field("url", &self.url)
            .field(
                "headers",
                &self.headers.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl<'a> RequestSpec<'a> {
    pub fn get(rate_key: &'static str, url: &'a str) -> Self {
        Self {
            rate_key,
            url,
            accept: "application/json",
            body: None,
            max_bytes: 5 * 1024 * 1024,
            timeout: Duration::from_secs(30),
            retries: 2,
            min_interval: Duration::ZERO,
            headers: &[],
        }
    }
}

/// Resultado de una descarga a disco.
#[derive(Debug, Clone)]
pub struct Downloaded {
    pub final_url: String,
    /// Bytes recibidos (antes de cualquier descompresión que haga el destino).
    pub bytes: u64,
    pub fetched_at: String,
}

/// Respuesta descargada.
#[derive(Debug, Clone)]
pub struct Fetched {
    pub final_url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub fetched_at: String,
}

#[derive(Debug)]
pub struct Net {
    http: reqwest::Client,
    doh_endpoint: &'static str,
    proxied: bool,
    last_request: Mutex<HashMap<&'static str, Instant>>,
}

impl Net {
    pub fn new(settings: &NetworkSettings, user_agent: &str) -> Result<Self, NetError> {
        // rustls necesita un proveedor criptográfico de proceso; si ya hay uno, se reutiliza.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut builder = reqwest::Client::builder()
            .user_agent(user_agent)
            .https_only(true)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS))
            // Sin proxies del sistema: solo el que el usuario configura en GH0ST.
            .no_proxy();
        if let Some(proxy) = &settings.proxy_url {
            let proxy = reqwest::Proxy::all(proxy)
                .map_err(|_| NetError::Config("URL de proxy no válida".into()))?;
            builder = builder.proxy(proxy);
        }
        let http = builder
            .build()
            .map_err(|e| NetError::Config(e.to_string()))?;
        Ok(Self {
            http,
            doh_endpoint: settings.doh_provider.endpoint(),
            proxied: settings.proxy_url.is_some(),
            last_request: Mutex::new(HashMap::new()),
        })
    }

    pub fn is_proxied(&self) -> bool {
        self.proxied
    }

    pub(crate) fn doh_endpoint(&self) -> &'static str {
        self.doh_endpoint
    }

    /// Ejecuta la petición con límites, reintentos y cancelación.
    pub async fn fetch(
        &self,
        spec: &RequestSpec<'_>,
        cancel: &CancellationToken,
    ) -> Result<Fetched, NetError> {
        let mut attempt = 0_u8;
        loop {
            self.wait_turn(spec.rate_key, spec.min_interval, cancel)
                .await?;
            match self.fetch_once(spec, cancel).await {
                Err(error) if error.is_transient() && attempt < spec.retries => {
                    attempt += 1;
                    let backoff = Duration::from_millis(1_000 * 3_u64.pow(u32::from(attempt) - 1));
                    tracing::debug!(key = spec.rate_key, %error, attempt, "reintento");
                    sleep_or_cancel(backoff, cancel).await?;
                }
                other => return other,
            }
        }
    }

    async fn fetch_once(
        &self,
        spec: &RequestSpec<'_>,
        cancel: &CancellationToken,
    ) -> Result<Fetched, NetError> {
        let mut request = match &spec.body {
            Some((content_type, body)) => self
                .http
                .post(spec.url)
                .header(CONTENT_TYPE, *content_type)
                .body(body.clone()),
            None => self.http.get(spec.url),
        };
        request = request.header(ACCEPT, spec.accept).timeout(spec.timeout);
        for (name, value) in spec.headers {
            request = request.header(*name, *value);
        }

        let fetched_at = crate::now();
        let mut response = tokio::select! {
            r = request.send() => r.map_err(|e| NetError::from_reqwest(&e))?,
            () = cancel.cancelled() => return Err(NetError::Cancelled),
        };

        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(NetError::Http { status });
        }
        if response
            .content_length()
            .is_some_and(|len| len > spec.max_bytes as u64)
        {
            return Err(NetError::TooLarge {
                limit: spec.max_bytes,
            });
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let final_url = response.url().to_string();

        let mut body = Vec::new();
        loop {
            let chunk = tokio::select! {
                c = response.chunk() => c.map_err(|e| NetError::from_reqwest(&e))?,
                () = cancel.cancelled() => return Err(NetError::Cancelled),
            };
            let Some(chunk) = chunk else { break };
            if body.len() + chunk.len() > spec.max_bytes {
                return Err(NetError::TooLarge {
                    limit: spec.max_bytes,
                });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Fetched {
            final_url,
            status,
            content_type,
            body,
            fetched_at,
        })
    }

    /// Descarga en streaming hacia `sink` (p. ej. un archivo o un descompresor), sin cargar la
    /// respuesta en memoria. `spec.max_bytes` limita los bytes recibidos. Sin reintentos: un
    /// fallo a mitad dejaría el destino a medias y el llamante debe descartarlo.
    pub async fn download(
        &self,
        spec: &RequestSpec<'_>,
        sink: &mut (dyn std::io::Write + Send),
        cancel: &CancellationToken,
    ) -> Result<Downloaded, NetError> {
        self.wait_turn(spec.rate_key, spec.min_interval, cancel)
            .await?;
        let request = self
            .http
            .get(spec.url)
            .header(ACCEPT, spec.accept)
            .timeout(spec.timeout);
        let fetched_at = crate::now();
        let mut response = tokio::select! {
            r = request.send() => r.map_err(|e| NetError::from_reqwest(&e))?,
            () = cancel.cancelled() => return Err(NetError::Cancelled),
        };
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(NetError::Http { status });
        }
        let limit = spec.max_bytes as u64;
        if response.content_length().is_some_and(|len| len > limit) {
            return Err(NetError::TooLarge {
                limit: spec.max_bytes,
            });
        }
        let final_url = response.url().to_string();
        let mut bytes = 0_u64;
        loop {
            let chunk = tokio::select! {
                c = response.chunk() => c.map_err(|e| NetError::from_reqwest(&e))?,
                () = cancel.cancelled() => return Err(NetError::Cancelled),
            };
            let Some(chunk) = chunk else { break };
            bytes += chunk.len() as u64;
            if bytes > limit {
                return Err(NetError::TooLarge {
                    limit: spec.max_bytes,
                });
            }
            sink.write_all(&chunk)
                .map_err(|e| NetError::Other(format!("no se pudo escribir la descarga: {e}")))?;
        }
        sink.flush()
            .map_err(|e| NetError::Other(format!("no se pudo escribir la descarga: {e}")))?;
        Ok(Downloaded {
            final_url,
            bytes,
            fetched_at,
        })
    }

    /// Espera hasta que haya pasado `interval` desde la última petición con la misma clave.
    pub(crate) async fn wait_turn(
        &self,
        key: &'static str,
        interval: Duration,
        cancel: &CancellationToken,
    ) -> Result<(), NetError> {
        if interval.is_zero() {
            return Ok(());
        }
        let wait = {
            let mut last = self
                .last_request
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            let next = last.get(key).map_or(now, |t| (*t + interval).max(now));
            last.insert(key, next);
            next.saturating_duration_since(now)
        };
        sleep_or_cancel(wait, cancel).await
    }
}

pub(crate) async fn sleep_or_cancel(
    duration: Duration,
    cancel: &CancellationToken,
) -> Result<(), NetError> {
    if duration.is_zero() {
        return if cancel.is_cancelled() {
            Err(NetError::Cancelled)
        } else {
            Ok(())
        };
    }
    tokio::select! {
        () = tokio::time::sleep(duration) => Ok(()),
        () = cancel.cancelled() => Err(NetError::Cancelled),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghost_core::settings::NetworkSettings;

    #[test]
    fn rejects_invalid_proxy_without_echoing_it() {
        let settings = NetworkSettings {
            proxy_url: Some("socks5h://user:secret@".into()),
            ..Default::default()
        };
        let error = Net::new(&settings, "test")
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(!error.contains("secret"), "{error}");
    }

    #[tokio::test]
    async fn rate_limiter_spaces_requests() {
        let net = Net::new(&NetworkSettings::default(), "test").unwrap();
        let cancel = CancellationToken::new();
        let start = Instant::now();
        for _ in 0..3 {
            net.wait_turn("k", Duration::from_millis(50), &cancel)
                .await
                .unwrap();
        }
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn cancellation_interrupts_waits() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let result = sleep_or_cancel(Duration::from_secs(60), &cancel).await;
        assert_eq!(result, Err(NetError::Cancelled));
    }

    #[test]
    fn debug_output_hides_header_values() {
        let spec = RequestSpec {
            headers: &[("hibp-api-key", "secreto")],
            ..RequestSpec::get("k", "https://example.com/")
        };
        let debug = format!("{spec:?}");
        assert!(debug.contains("hibp-api-key") && !debug.contains("secreto"));
    }

    #[tokio::test]
    async fn plain_http_is_refused() {
        let net = Net::new(&NetworkSettings::default(), "test").unwrap();
        let spec = RequestSpec {
            retries: 0,
            ..RequestSpec::get("k", "http://example.com/")
        };
        let result = net.fetch(&spec, &CancellationToken::new()).await;
        assert!(result.is_err());
    }
}
