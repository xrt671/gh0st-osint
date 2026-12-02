//! WHOIS (RFC 3912) por TCP/43. Solo se usa cuando el registro no ofrece RDAP.
//!
//! No pasa por el proxy HTTP: si hay un proxy configurado, la consulta se rechaza en lugar de
//! salir directamente y revelar la IP del investigador.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::client::{Net, sleep_or_cancel};
use crate::error::NetError;

const PORT: u16 = 43;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE: usize = 512 * 1024;
const MIN_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct WhoisResponse {
    pub server: String,
    pub query: String,
    pub text: String,
    pub raw: Vec<u8>,
    pub fetched_at: String,
}

impl Net {
    pub async fn whois(
        &self,
        server: &str,
        query: &str,
        cancel: &CancellationToken,
    ) -> Result<WhoisResponse, NetError> {
        if self.is_proxied() {
            return Err(NetError::ProxyUnsupported("WHOIS"));
        }
        if !is_hostname(server) || !is_hostname(query) {
            return Err(NetError::InvalidResponse(
                "servidor o consulta WHOIS no válidos".into(),
            ));
        }
        self.wait_turn("whois", MIN_INTERVAL, cancel).await?;
        let fetched_at = crate::now();

        let exchange = async {
            let mut stream =
                tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((server, PORT)))
                    .await
                    .map_err(|_| NetError::Timeout)?
                    .map_err(|e| NetError::Connect(e.to_string()))?;
            stream
                .write_all(format!("{query}\r\n").as_bytes())
                .await
                .map_err(|e| NetError::Connect(e.to_string()))?;

            let mut raw = Vec::new();
            let mut limited = (&mut stream).take(MAX_RESPONSE as u64 + 1);
            tokio::time::timeout(READ_TIMEOUT, limited.read_to_end(&mut raw))
                .await
                .map_err(|_| NetError::Timeout)?
                .map_err(|e| NetError::Other(e.to_string()))?;
            if raw.len() > MAX_RESPONSE {
                return Err(NetError::TooLarge {
                    limit: MAX_RESPONSE,
                });
            }
            Ok(raw)
        };

        let raw = tokio::select! {
            r = exchange => r?,
            r = sleep_or_cancel(Duration::MAX, cancel) => { r?; unreachable_cancel()? }
        };
        Ok(WhoisResponse {
            server: server.to_owned(),
            query: query.to_owned(),
            text: String::from_utf8_lossy(&raw).into_owned(),
            raw,
            fetched_at,
        })
    }
}

/// `sleep_or_cancel(Duration::MAX)` solo termina por cancelación.
fn unreachable_cancel() -> Result<Vec<u8>, NetError> {
    Err(NetError::Cancelled)
}

/// Nombre de host ASCII razonable: evita inyectar otra cosa en la conexión TCP.
fn is_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghost_core::settings::NetworkSettings;

    #[test]
    fn hostnames_cannot_carry_extra_commands() {
        assert!(is_hostname("whois.verisign-grs.com"));
        assert!(!is_hostname("example.com\r\nother"));
        assert!(!is_hostname("example.com -x"));
    }

    #[tokio::test]
    async fn refuses_to_bypass_the_proxy() {
        let settings = NetworkSettings {
            proxy_url: Some("socks5h://127.0.0.1:9050".into()),
            ..Default::default()
        };
        let net = Net::new(&settings, "test").unwrap();
        let result = net
            .whois("whois.iana.org", "com", &CancellationToken::new())
            .await;
        assert_eq!(result.err(), Some(NetError::ProxyUnsupported("WHOIS")));
    }
}
