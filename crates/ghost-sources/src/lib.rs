//! Adaptadores a fuentes públicas.
//!
//! Cada adaptador:
//! - consulta una sola fuente a través de `ghost-net` (nunca abre conexiones por su cuenta);
//! - conserva la respuesta original como artefacto;
//! - devuelve observaciones con su procedencia (método, credibilidad, transformaciones);
//! - informa de fallos parciales como avisos y de fallos totales como error, sin ocultarlos.
//!
//! Las funciones `parse_*` son puras y se prueban con respuestas de ejemplo.

pub mod abusech;
pub mod abuseipdb;
pub mod asn;
pub mod certs;
pub mod ct;
pub mod custom;
pub mod dns;
pub mod email;
pub mod geo;
pub mod gleif;
pub mod greynoise;
pub mod hibp;
pub mod internetdb;
pub mod mail;
pub mod metadata;
pub mod otx;
pub mod ptr;
pub mod rdap;
pub mod rdap_ip;
pub mod threat;
pub mod tls;
pub mod tor_exit;
pub mod virustotal;
pub mod whois;
pub mod wikidata;
pub mod x509;

use std::net::IpAddr;

use ghost_net::NetError;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error(transparent)]
    Net(#[from] NetError),
    /// La fuente no cubre este objetivo (p. ej. TLD sin servicio RDAP).
    #[error("{0}")]
    Unsupported(String),
    #[error("respuesta inesperada de la fuente: {0}")]
    Parse(String),
    /// Todas las consultas de la fuente fallaron; se incluye el primer error.
    #[error("todas las consultas fallaron: {0}")]
    AllFailed(String),
}

impl SourceError {
    /// Código estable para la interfaz.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Net(e) => e.code(),
            Self::Unsupported(_) => "unsupported",
            Self::Parse(_) => "parse",
            Self::AllFailed(_) => "all_failed",
        }
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::Net(NetError::Cancelled))
    }
}

/// Recorta un texto para mensajes de error y resúmenes.
pub(crate) fn excerpt(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let cut: String = text.chars().take(max).collect();
        format!("{cut}…")
    }
}

/// Etiquetas invertidas de una IP para consultas DNS (`192.0.2.10` → `10.2.0.192`; IPv6 por
/// nibbles).
pub(crate) fn reverse_labels(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}")
        }
        IpAddr::V6(v6) => {
            let hex = format!("{:032x}", u128::from(v6));
            let mut labels: Vec<String> = hex.chars().rev().map(String::from).collect();
            labels.shrink_to_fit();
            labels.join(".")
        }
    }
}
