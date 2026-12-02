//! Toda la red de GH0ST pasa por aquí (ADR 0008).
//!
//! - HTTPS obligatorio (rustls con el almacén de certificados del sistema).
//! - Límite de tamaño de respuesta, timeout y reintentos con espera creciente para fallos
//!   transitorios (timeouts, 429, 5xx).
//! - Intervalo mínimo entre peticiones por fuente, para respetar los límites de los servicios.
//! - Proxy opcional (SOCKS5/HTTP). Con proxy, las conexiones que no pueden pasar por él (WHOIS
//!   y el handshake TLS directo) se rechazan en lugar de salir directamente.
//! - Cancelación cooperativa en cada espera.

mod client;
pub mod dns;
mod error;
pub mod tls;
pub mod whois;

pub use client::{Downloaded, Fetched, Net, RequestSpec};
pub use error::NetError;
pub use tls::{TRUST_STORE, TlsHandshake, TlsVerification};
pub use tokio_util::sync::CancellationToken;

/// Marca de tiempo RFC 3339 en UTC con milisegundos.
pub fn now() -> String {
    use time::format_description::well_known::Rfc3339;
    let now = time::OffsetDateTime::now_utc();
    let ms = u32::from(now.millisecond()) * 1_000_000;
    now.replace_nanosecond(ms)
        .unwrap_or(now)
        .format(&Rfc3339)
        .unwrap_or_else(|_| now.unix_timestamp().to_string())
}
