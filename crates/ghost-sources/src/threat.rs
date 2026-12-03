//! Vocabulario común de las fuentes de threat intelligence.
//!
//! Cada fuente devuelve sus propios datos (`threat.<fuente>.*`) y, además, un **veredicto**
//! normalizado (`threat.verdict`) con el que la interfaz resume sin mezclar fuentes: cada
//! veredicto lleva su fuente y el motivo. Las familias de malware se guardan como entidades
//! (`malware`) para que indicadores distintos de la misma familia se relacionen en el grafo.
//!
//! Solo consultas por indicador (IP, dominio o hash): nunca se suben archivos, URLs ni muestras,
//! y nunca se descarga malware.

use std::net::IpAddr;

use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate,
};
use ghost_core::{EntityKind, EntityRef};
use ghost_net::{CancellationToken, Fetched, Net, NetError, RequestSpec};
use serde_json::{Value, json};

use crate::SourceError;

/// Veredicto de una fuente sobre el indicador.
pub const VERDICT: Predicate = Predicate::new("threat.verdict", None);
/// Familia de malware asociada al indicador.
pub const MALWARE: Predicate = Predicate::new("threat.malware", Some("associated_with"));
/// Etiqueta asignada por la fuente (`botnet`, `phishing`, `scanner`…).
pub const TAG: Predicate = Predicate::new("threat.tag", None);
/// MD5/SHA-1 → el archivo (SHA-256) al que corresponde, según la fuente.
pub const HASH_OF: Predicate = Predicate::new("threat.sha256", Some("hash_of"));

/// Como mucho tantas familias, etiquetas o elementos de una lista por fuente.
pub(crate) const MAX_ITEMS: usize = 20;

/// Valoración normalizada. No es una afirmación de seguridad: `NoReports` significa que la
/// fuente no tiene informes, no que el indicador sea inofensivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// La fuente lo identifica como malicioso (malware, C2, phishing…).
    Malicious,
    /// Hay indicios (pocas detecciones, informes recientes).
    Suspicious,
    /// Informes aislados o de poca confianza.
    Low,
    /// La fuente lo identifica como legítimo (servicio conocido, lista blanca).
    Benign,
    /// La fuente no tiene informes sobre el indicador.
    NoReports,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malicious => "malicious",
            Self::Suspicious => "suspicious",
            Self::Low => "low",
            Self::Benign => "benign",
            Self::NoReports => "no_reports",
        }
    }
}

/// Algoritmo de un hash de archivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
}

impl HashAlgo {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }
}

/// Lo que se consulta, derivado de la entidad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Indicator {
    Ip(IpAddr),
    Domain(String),
    Hash { algo: HashAlgo, hex: String },
}

impl Indicator {
    /// Indicador de una entidad `ip`, `domain`, `document` (SHA-256) o `indicator`
    /// (`md5:<hex>`, `sha1:<hex>`).
    pub fn from_entity(entity: &EntityRef) -> Option<Self> {
        let value = entity.canonical();
        match entity.kind() {
            EntityKind::Ip => value.parse().ok().map(Self::Ip),
            EntityKind::Domain => Some(Self::Domain(value.to_owned())),
            EntityKind::Document => Some(Self::Hash {
                algo: HashAlgo::Sha256,
                hex: value.to_owned(),
            }),
            EntityKind::Indicator => {
                let (algo, hex) = value.split_once(':')?;
                let algo = match algo {
                    "md5" => HashAlgo::Md5,
                    "sha1" => HashAlgo::Sha1,
                    _ => return None,
                };
                Some(Self::Hash {
                    algo,
                    hex: hex.to_owned(),
                })
            }
            _ => None,
        }
    }

    /// Valor tal como se envía a las fuentes.
    pub fn value(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Domain(domain) => domain.clone(),
            Self::Hash { hex, .. } => hex.clone(),
        }
    }

    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Ip(_) => "ip",
            Self::Domain(_) => "domain",
            Self::Hash { .. } => "hash",
        }
    }
}

/// Construye las observaciones de una fuente sobre un mismo sujeto.
pub(crate) struct Observations {
    target: EntityRef,
    observed_at: String,
    pub method: &'static str,
    pub items: Vec<ObservationDraft>,
}

impl Observations {
    pub fn new(target: &EntityRef, observed_at: &str, method: &'static str) -> Self {
        Self {
            target: target.clone(),
            observed_at: observed_at.to_owned(),
            method,
            items: Vec::new(),
        }
    }

    pub fn push_on(
        &mut self,
        subject: EntityRef,
        predicate: Predicate,
        object: ObservationObject,
        credibility: Credibility,
        qualifiers: Value,
        artifact: usize,
    ) {
        self.items.push(ObservationDraft {
            subject,
            predicate,
            object,
            observed_at: self.observed_at.clone(),
            method: self.method,
            credibility,
            transformations: vec![],
            qualifiers,
            artifact: Some(artifact),
        });
    }

    /// Hecho literal sobre el objetivo.
    pub fn literal(
        &mut self,
        predicate: Predicate,
        value: impl Into<String>,
        qualifiers: Value,
        artifact: usize,
    ) {
        self.push_on(
            self.target.clone(),
            predicate,
            ObservationObject::Literal(value.into()),
            Credibility::PROBABLE,
            qualifiers,
            artifact,
        );
    }

    pub fn verdict(&mut self, verdict: Verdict, reason: impl Into<String>, artifact: usize) {
        self.literal(
            VERDICT,
            verdict.as_str(),
            json!({ "reason": reason.into() }),
            artifact,
        );
    }

    /// Familia de malware (como entidad). Devuelve `false` si el nombre no es válido.
    pub fn malware(&mut self, name: &str, credibility: Credibility, artifact: usize) -> bool {
        let Ok(family) = EntityRef::malware(name) else {
            return false;
        };
        if self.items.iter().any(|o| {
            o.predicate == MALWARE
                && matches!(&o.object, ObservationObject::Entity(e) if e.key() == family.key())
        }) {
            return true;
        }
        self.push_on(
            self.target.clone(),
            MALWARE,
            ObservationObject::Entity(family),
            credibility,
            json!({}),
            artifact,
        );
        true
    }

    /// Etiquetas (sin repetir, como mucho `MAX_ITEMS`).
    pub fn tags<'a>(&mut self, tags: impl IntoIterator<Item = &'a str>, artifact: usize) {
        let mut seen: Vec<String> = self
            .items
            .iter()
            .filter(|o| o.predicate == TAG)
            .filter_map(|o| match &o.object {
                ObservationObject::Literal(v) => Some(v.clone()),
                ObservationObject::Entity(_) => None,
            })
            .collect();
        for tag in tags {
            let tag = tag.trim().to_lowercase();
            if tag.is_empty() || tag.len() > 64 || seen.len() >= MAX_ITEMS || seen.contains(&tag) {
                continue;
            }
            seen.push(tag.clone());
            self.literal(TAG, tag, json!({}), artifact);
        }
    }

    /// El MD5/SHA-1 consultado corresponde a este SHA-256 (según la fuente).
    pub fn hash_of(&mut self, sha256: &str, artifact: usize) {
        if self.target.kind() != EntityKind::Indicator {
            return;
        }
        if let Ok(document) = EntityRef::document(sha256, None) {
            self.push_on(
                self.target.clone(),
                HASH_OF,
                ObservationObject::Entity(document),
                Credibility::PROBABLE,
                json!({}),
                artifact,
            );
        }
    }
}

/// Resultado de una petición a una API de threat intelligence.
pub(crate) enum Response {
    Found(Fetched),
    /// 404: la fuente no conoce el indicador.
    NotFound {
        fetched_at: String,
    },
}

/// Hace la petición y traduce los errores habituales de autenticación y cupo a mensajes
/// comprensibles (sin el valor de la clave).
pub(crate) async fn request(
    net: &Net,
    spec: &RequestSpec<'_>,
    service: &str,
    cancel: &CancellationToken,
) -> Result<Response, SourceError> {
    match net.fetch(spec, cancel).await {
        Ok(fetched) => Ok(Response::Found(fetched)),
        Err(NetError::Http { status: 404 }) => Ok(Response::NotFound {
            fetched_at: ghost_net::now(),
        }),
        Err(NetError::Http { status: 401 }) => Err(SourceError::Unsupported(ghost_core::tr!(
            "{service} rechazó la clave de API (401): revísala en Ajustes",
            "{service} rejected the API key (401): check it in Settings"
        ))),
        Err(NetError::Http { status: 403 }) => Err(SourceError::Unsupported(ghost_core::tr!(
            "{service} denegó la consulta (403): la clave no tiene acceso o la cuenta está limitada",
            "{service} denied the query (403): the key has no access or the account is limited"
        ))),
        Err(NetError::Http { status: 429 }) => Err(SourceError::Unsupported(ghost_core::tr!(
            "{service} indica que se ha agotado el cupo de consultas (429): espera o revisa tu plan",
            "{service} says the query quota is used up (429): wait or check your plan"
        ))),
        Err(error) => Err(error.into()),
    }
}

/// Artefacto JSON (o el texto de un 404) de una petición.
pub(crate) fn artifact(request_summary: String, response: &Response) -> ArtifactDraft {
    match response {
        Response::Found(fetched) => ArtifactDraft {
            fetched_at: fetched.fetched_at.clone(),
            request_summary,
            media_type: fetched
                .content_type
                .clone()
                .unwrap_or_else(|| "application/json".into()),
            body: fetched.body.clone(),
        },
        Response::NotFound { fetched_at } => ArtifactDraft {
            fetched_at: fetched_at.clone(),
            request_summary,
            media_type: "text/plain".into(),
            body: b"HTTP 404: la fuente no conoce este indicador".to_vec(),
        },
    }
}

pub(crate) fn parse_json(body: &[u8], service: &str) -> Result<Value, SourceError> {
    serde_json::from_slice(body).map_err(|e| SourceError::Parse(format!("JSON de {service}: {e}")))
}

/// Texto de un campo JSON (cadena o número), sin vacíos.
pub(crate) fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Entero de un campo JSON (número o cadena numérica).
pub(crate) fn int(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Lista de cadenas de un campo JSON (o vacía).
pub(crate) fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| items.iter().filter_map(text).collect())
        .unwrap_or_default()
}

/// Fecha Unix (segundos) en RFC 3339.
pub(crate) fn unix_date(value: &Value) -> Option<String> {
    let seconds = int(value)?;
    let time = time::OffsetDateTime::from_unix_timestamp(seconds).ok()?;
    time.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn indicators_from_entities() {
        let ip = EntityRef::ip("203.0.113.9").unwrap();
        assert_eq!(Indicator::from_entity(&ip).unwrap().kind(), "ip");
        let md5 = EntityRef::file_hash("44d88612fea8a8f36de82e1278abb02f").unwrap();
        assert_eq!(
            Indicator::from_entity(&md5),
            Some(Indicator::Hash {
                algo: HashAlgo::Md5,
                hex: "44d88612fea8a8f36de82e1278abb02f".into()
            })
        );
        let org = EntityRef::organization("ACME").unwrap();
        assert_eq!(Indicator::from_entity(&org), None);
    }

    #[test]
    fn tags_are_deduplicated_and_bounded() {
        let target = EntityRef::domain("example.com").unwrap();
        let mut obs = Observations::new(&target, "2026-01-01T00:00:00Z", "test");
        obs.tags(["Botnet", "botnet", " ", "c2"], 0);
        let many: Vec<String> = (0..50).map(|i| format!("t{i}")).collect();
        obs.tags(many.iter().map(String::as_str), 0);
        assert_eq!(obs.items.len(), MAX_ITEMS);
        assert!(obs.malware("Emotet", Credibility::PROBABLE, 0));
        assert!(obs.malware("emotet", Credibility::PROBABLE, 0));
        assert_eq!(
            obs.items.iter().filter(|o| o.predicate == MALWARE).count(),
            1
        );
    }

    #[test]
    fn json_helpers() {
        assert_eq!(int(&json!("12")), Some(12));
        assert_eq!(text(&json!(" ")), None);
        assert_eq!(
            unix_date(&json!(0)).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
    }
}
