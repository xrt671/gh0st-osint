//! Fuentes personalizadas: APIs HTTP que el analista da de alta en Ajustes y que el módulo
//! Threat Intelligence consulta como una fuente más.
//!
//! - Solo HTTPS y solo `GET`. El indicador se inserta en la URL (`{indicator}`); el host no
//!   puede depender del indicador.
//! - La clave, si hace falta, se guarda en el llavero del sistema, nunca aquí.
//! - De la respuesta JSON se extraen los campos que indique el analista (JSON Pointer); la
//!   respuesta completa se guarda siempre como evidencia.

use serde::{Deserialize, Serialize};

use crate::provenance::Reliability;

/// Como mucho tantas fuentes personalizadas.
pub const MAX_SOURCES: usize = 50;
/// Como mucho tantos campos extraídos por fuente.
pub const MAX_FIELDS: usize = 20;
const MAX_NAME: usize = 60;
const MAX_URL: usize = 1000;
const MAX_POINTER: usize = 300;
const MAX_TOKEN: usize = 64;

/// Marcador del indicador en la plantilla de URL.
pub const INDICATOR_PLACEHOLDER: &str = "{indicator}";
/// Marcador del tipo de indicador (`ip`, `domain` o `hash`).
pub const KIND_PLACEHOLDER: &str = "{kind}";

/// Tipo de indicador que admite una fuente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    Ip,
    Domain,
    Hash,
}

impl IndicatorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Domain => "domain",
            Self::Hash => "hash",
        }
    }
}

/// Cómo se envía la clave de API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CustomAuth {
    /// Sin clave.
    None,
    /// En una cabecera (`x-apikey: <clave>`).
    Header { name: String },
    /// `Authorization: Bearer <clave>`.
    Bearer,
    /// En un parámetro de la URL (`?key=<clave>`). Nunca aparece en la evidencia guardada.
    Query { param: String },
}

impl CustomAuth {
    pub const fn needs_key(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Campo que se extrae de la respuesta JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CustomField {
    /// Nombre con el que se muestra (`score`, `país`…).
    pub label: String,
    /// JSON Pointer (RFC 6901): `/data/attributes/reputation`.
    pub pointer: String,
}

/// Definición de una fuente personalizada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CustomSource {
    /// Identificador estable. `None` al crearla.
    pub id: Option<u32>,
    pub name: String,
    /// `https://api.example.com/v1/lookup/{indicator}`.
    pub url_template: String,
    pub kinds: Vec<IndicatorKind>,
    pub auth: CustomAuth,
    /// Fiabilidad que el analista atribuye a la fuente (escala Admiralty).
    pub reliability: Reliability,
    pub fields: Vec<CustomField>,
}

/// Motivo por el que una definición no es válida. `field` indica el campo del formulario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum CustomSourceError {
    #[error("nombre vacío, demasiado largo o con caracteres de control")]
    InvalidName,
    #[error("ya hay una fuente con ese nombre")]
    DuplicateName,
    #[error("la URL debe ser https://, contener {{indicator}} y no tener el indicador en el host")]
    #[serde(rename = "invalid_url_template")]
    InvalidUrl,
    #[error("elige al menos un tipo de indicador")]
    NoKinds,
    #[error("nombre de cabecera o de parámetro no válido")]
    InvalidAuthName,
    #[error("campo no válido: nombre de 1 a 60 caracteres y JSON Pointer que empiece por /")]
    InvalidField,
    #[error("demasiados campos (máximo 20)")]
    TooManyFields,
    #[error("demasiadas fuentes personalizadas (máximo 50)")]
    TooManySources,
    #[error("la fuente personalizada no existe")]
    #[serde(rename = "unknown_custom_source")]
    NotFound,
}

impl CustomSourceError {
    /// Campo del formulario al que se refiere el error.
    pub const fn field(self) -> &'static str {
        match self {
            Self::InvalidName | Self::DuplicateName => "name",
            Self::InvalidUrl => "urlTemplate",
            Self::NoKinds => "kinds",
            Self::InvalidAuthName => "auth",
            Self::InvalidField | Self::TooManyFields => "fields",
            Self::TooManySources | Self::NotFound => "id",
        }
    }
}

fn clean_text(value: &str, max: usize) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && value.chars().count() <= max && !value.chars().any(char::is_control))
        .then(|| value.to_owned())
}

/// Nombre de cabecera HTTP (token de RFC 9110) que no sea de las que gestiona el cliente.
fn valid_header_name(name: &str) -> bool {
    const RESERVED: [&str; 10] = [
        "host",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
        "trailer",
        "accept",
        "user-agent",
    ];
    let lower = name.to_ascii_lowercase();
    !name.is_empty()
        && name.len() <= MAX_TOKEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        && !RESERVED.contains(&lower.as_str())
        && !lower.starts_with("proxy-")
}

fn valid_query_param(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_TOKEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

/// La plantilla es `https://host/...` con `{indicator}` fuera del host y sin otros marcadores.
fn valid_template(template: &str) -> bool {
    if template.len() > MAX_URL
        || template
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Some(rest) = template.strip_prefix("https://") else {
        return false;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains(['{', '}', '@']) {
        return false;
    }
    if !template.contains(INDICATOR_PLACEHOLDER) {
        return false;
    }
    // Solo los marcadores conocidos.
    let stripped = template
        .replace(INDICATOR_PLACEHOLDER, "x")
        .replace(KIND_PLACEHOLDER, "x");
    if stripped.contains(['{', '}']) {
        return false;
    }
    url::Url::parse(&stripped)
        .is_ok_and(|u| u.scheme() == "https" && u.host_str().is_some_and(|h| !h.is_empty()))
}

impl CustomSource {
    /// Normaliza y valida la definición (sin comprobar nombres repetidos ni el número total).
    pub fn validated(mut self) -> Result<Self, CustomSourceError> {
        self.name = clean_text(&self.name, MAX_NAME).ok_or(CustomSourceError::InvalidName)?;
        self.url_template = self.url_template.trim().to_owned();
        if !valid_template(&self.url_template) {
            return Err(CustomSourceError::InvalidUrl);
        }
        self.kinds.sort();
        self.kinds.dedup();
        if self.kinds.is_empty() {
            return Err(CustomSourceError::NoKinds);
        }
        self.auth = match self.auth {
            CustomAuth::Header { name } => {
                let name = name.trim().to_owned();
                if !valid_header_name(&name) {
                    return Err(CustomSourceError::InvalidAuthName);
                }
                CustomAuth::Header { name }
            }
            CustomAuth::Query { param } => {
                let param = param.trim().to_owned();
                if !valid_query_param(&param) {
                    return Err(CustomSourceError::InvalidAuthName);
                }
                CustomAuth::Query { param }
            }
            other => other,
        };
        if self.fields.len() > MAX_FIELDS {
            return Err(CustomSourceError::TooManyFields);
        }
        self.fields = self
            .fields
            .into_iter()
            .map(|f| {
                let label =
                    clean_text(&f.label, MAX_NAME).ok_or(CustomSourceError::InvalidField)?;
                let pointer = f.pointer.trim().to_owned();
                if !pointer.starts_with('/')
                    || pointer.len() > MAX_POINTER
                    || pointer.chars().any(char::is_control)
                {
                    return Err(CustomSourceError::InvalidField);
                }
                Ok(CustomField { label, pointer })
            })
            .collect::<Result<_, _>>()?;
        Ok(self)
    }

    pub fn supports(&self, kind: IndicatorKind) -> bool {
        self.kinds.contains(&kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(url: &str) -> CustomSource {
        CustomSource {
            id: None,
            name: "  Mi API ".into(),
            url_template: url.into(),
            kinds: vec![IndicatorKind::Ip, IndicatorKind::Ip],
            auth: CustomAuth::Header {
                name: " x-apikey ".into(),
            },
            reliability: Reliability::F,
            fields: vec![CustomField {
                label: "score".into(),
                pointer: "/data/score".into(),
            }],
        }
    }

    #[test]
    fn normalizes_a_valid_definition() {
        let s = source("https://api.example.com/v1/{kind}/{indicator}?full=1")
            .validated()
            .unwrap();
        assert_eq!(s.name, "Mi API");
        assert_eq!(s.kinds, [IndicatorKind::Ip]);
        assert_eq!(
            s.auth,
            CustomAuth::Header {
                name: "x-apikey".into()
            }
        );
    }

    #[test]
    fn rejects_unsafe_templates() {
        for bad in [
            "http://api.example.com/{indicator}",
            "https://{indicator}.example.com/",
            "https://user@api.example.com/{indicator}",
            "https://api.example.com/lookup",
            "https://api.example.com/{indicator}/{other}",
            "https://api.example.com/{indicator} x",
            "ftp://api.example.com/{indicator}",
            "https:///{indicator}",
        ] {
            assert_eq!(
                source(bad).validated(),
                Err(CustomSourceError::InvalidUrl),
                "{bad}"
            );
        }
    }

    #[test]
    fn rejects_bad_auth_and_fields() {
        let mut s = source("https://api.example.com/{indicator}");
        s.auth = CustomAuth::Header {
            name: "Host".into(),
        };
        assert_eq!(
            s.clone().validated(),
            Err(CustomSourceError::InvalidAuthName)
        );
        s.auth = CustomAuth::Query {
            param: "a b".into(),
        };
        assert_eq!(
            s.clone().validated(),
            Err(CustomSourceError::InvalidAuthName)
        );
        s.auth = CustomAuth::Bearer;
        s.fields[0].pointer = "data.score".into();
        assert_eq!(s.clone().validated(), Err(CustomSourceError::InvalidField));
        s.fields = vec![];
        s.kinds = vec![];
        assert_eq!(s.validated(), Err(CustomSourceError::NoKinds));
    }
}
