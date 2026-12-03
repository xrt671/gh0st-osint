//! Fuentes personalizadas: una API HTTP que el analista da de alta en Ajustes
//! (`ghost_core::custom_source`).
//!
//! - `GET` por HTTPS a la plantilla de URL con el indicador. La clave va en una cabecera o en
//!   un parámetro; en este último caso se sustituye por `***` en la evidencia.
//! - La respuesta completa se guarda como artefacto. De ella solo se extraen los campos que el
//!   analista definió (JSON Pointer), con credibilidad «no se puede valorar» y la fiabilidad
//!   que el analista asignó a la fuente.
//! - Cada fuente tiene sus propios predicados (`threat.custom.<id>` y
//!   `threat.custom.<id>.response`) para que fuentes distintas no se mezclen.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::custom_source::{
    CustomAuth, CustomSource, INDICATOR_PLACEHOLDER, IndicatorKind, KIND_PLACEHOLDER,
};
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationObject, Predicate, SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::{Value, json};

use crate::threat::{self, Indicator, MAX_ITEMS, Observations, Response};
use crate::{SourceError, excerpt};

const METHOD: &str = "custom-api-get";
const MAX_VALUE: usize = 500;
const REDACTED: &str = "***";

/// Cadenas de vida estática para identificadores de fuentes definidas en tiempo de ejecución
/// (`SourceInfo`, predicados y cabeceras las necesitan). Cada cadena distinta se reserva una
/// sola vez, así que la memoria está acotada por las definiciones que haya habido.
fn intern(value: &str) -> &'static str {
    static POOL: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut pool = POOL
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(found) = pool.get(value) {
        return found;
    }
    let leaked: &'static str = Box::leak(value.to_owned().into_boxed_str());
    pool.insert(leaked);
    leaked
}

fn id_of(source: &CustomSource) -> u32 {
    source.id.unwrap_or_default()
}

/// Fuente de procedencia de una definición.
pub fn source_info(source: &CustomSource) -> SourceInfo {
    let id = intern(&format!("custom.{}", id_of(source)));
    let origin = url::Url::parse(&source.url_template.replace(['{', '}'], ""))
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_default();
    SourceInfo {
        id,
        name: intern(&source.name),
        class: SourceClass::ThirdPartyPassive,
        reliability: source.reliability,
        independence_group: id,
        url: intern(&origin),
    }
}

/// Valor extraído de un campo (`threat.custom.<id>`).
pub fn field_predicate(id: u32) -> Predicate {
    Predicate::new(intern(&format!("threat.custom.{id}")), None)
}

/// Resultado de la consulta (`found` o `not_found`).
pub fn response_predicate(id: u32) -> Predicate {
    Predicate::new(intern(&format!("threat.custom.{id}.response")), None)
}

pub const fn indicator_kind(indicator: &Indicator) -> IndicatorKind {
    match indicator {
        Indicator::Ip(_) => IndicatorKind::Ip,
        Indicator::Domain(_) => IndicatorKind::Domain,
        Indicator::Hash { .. } => IndicatorKind::Hash,
    }
}

/// URL de la petición y la que se guarda en la evidencia (sin la clave).
pub fn build_url(
    source: &CustomSource,
    indicator: &Indicator,
    key: Option<&str>,
) -> Result<(String, String), SourceError> {
    let value = indicator.value();
    // IP, dominio canónico (ASCII) o hash hexadecimal: nada que escapar.
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:-_".contains(&b))
    {
        return Err(SourceError::Unsupported(ghost_core::tr!(
            "el indicador tiene caracteres no admitidos en una URL",
            "the indicator has characters not allowed in a URL"
        )));
    }
    let raw = source
        .url_template
        .replace(INDICATOR_PLACEHOLDER, &value)
        .replace(KIND_PLACEHOLDER, indicator.kind());
    let url = url::Url::parse(&raw).map_err(|e| {
        SourceError::Unsupported(ghost_core::tr!("URL no válida: {e}", "invalid URL: {e}"))
    })?;
    if url.scheme() != "https" {
        return Err(SourceError::Unsupported(ghost_core::tr!(
            "solo se admiten URLs https",
            "only https URLs are allowed"
        )));
    }
    match &source.auth {
        CustomAuth::Query { param } => {
            let key = key.ok_or_else(|| {
                SourceError::Unsupported(ghost_core::tr!("falta la clave", "the key is missing"))
            })?;
            let mut request = url.clone();
            request.query_pairs_mut().append_pair(param, key);
            let mut summary = url;
            summary.query_pairs_mut().append_pair(param, REDACTED);
            Ok((request.into(), summary.into()))
        }
        _ => Ok((url.to_string(), url.into())),
    }
}

/// Valores de un campo: escalares tal cual, listas elemento a elemento, objetos como JSON.
fn values_of(value: &Value) -> Vec<String> {
    let scalar = |v: &Value| match v {
        Value::Null => None,
        Value::String(s) => Some(s.trim().to_owned()).filter(|s| !s.is_empty()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        other => Some(other.to_string()),
    };
    let mut out: Vec<String> = match value {
        Value::Array(items) => items.iter().filter_map(scalar).collect(),
        other => scalar(other).into_iter().collect(),
    };
    out.dedup();
    out.truncate(MAX_ITEMS);
    out.into_iter()
        .map(|v| excerpt(&v.replace(char::is_control, " "), MAX_VALUE))
        .collect()
}

pub fn build_outcome(
    source: &CustomSource,
    target: &EntityRef,
    body: Option<&[u8]>,
    artifact: ArtifactDraft,
) -> SourceOutcome {
    let info = source_info(source);
    let id = id_of(source);
    let mut obs = Observations::new(target, &artifact.fetched_at, METHOD);
    let mut warnings = Vec::new();
    let mut notes = Vec::new();
    let fact = |obs: &mut Observations, predicate, value: String, qualifiers| {
        obs.push_on(
            target.clone(),
            predicate,
            ObservationObject::Literal(value),
            Credibility::CANNOT_JUDGE,
            qualifiers,
            0,
        );
    };
    let status = if body.is_some() { "found" } else { "not_found" };
    fact(
        &mut obs,
        response_predicate(id),
        status.into(),
        json!({
            "source": source.name,
            "bytes": body.map_or(0, <[u8]>::len),
            "mediaType": artifact.media_type,
        }),
    );

    if let Some(body) = body
        && !source.fields.is_empty()
    {
        match serde_json::from_slice::<Value>(body) {
            Ok(json) => {
                for field in &source.fields {
                    let values = json.pointer(&field.pointer).map(values_of);
                    match values {
                        Some(values) if !values.is_empty() => {
                            for value in values {
                                fact(
                                    &mut obs,
                                    field_predicate(id),
                                    format!("{}: {value}", field.label),
                                    json!({
                                        "source": source.name,
                                        "field": field.label,
                                        "pointer": field.pointer,
                                        "value": value,
                                    }),
                                );
                            }
                        }
                        _ => notes.push(ghost_core::tr!(
                            "el campo «{}» ({}) no está en la respuesta",
                            "the field “{}” ({}) is not in the response",
                            field.label,
                            field.pointer
                        )),
                    }
                }
            }
            Err(_) => warnings.push(ghost_core::tr!(
                "la respuesta no es JSON: no se extrajeron campos (se guarda como evidencia)",
                "the response is not JSON: no fields were extracted (it is kept as evidence)"
            )),
        }
    }
    SourceOutcome {
        source: info,
        artifacts: vec![artifact],
        observations: obs.items,
        warnings,
        notes,
    }
}

/// Consulta una fuente personalizada. `key` es obligatoria si la fuente usa autenticación.
pub async fn collect(
    net: &Net,
    target: &EntityRef,
    source: &CustomSource,
    key: Option<&str>,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let indicator = Indicator::from_entity(target).ok_or_else(|| {
        SourceError::Unsupported(ghost_core::tr!(
            "tipo de indicador no admitido",
            "unsupported indicator type"
        ))
    })?;
    if !source.supports(indicator_kind(&indicator)) {
        return Err(SourceError::Unsupported(ghost_core::tr!(
            "la fuente no admite este tipo de indicador",
            "the source does not support this indicator type"
        )));
    }
    if source.auth.needs_key() && key.is_none() {
        return Err(SourceError::Unsupported(ghost_core::tr!(
            "falta la clave de API",
            "the API key is missing"
        )));
    }
    let (url, summary) = build_url(source, &indicator, key)?;
    let bearer = key.map(|k| format!("Bearer {k}"));
    let headers: Vec<(&'static str, &str)> = match (&source.auth, key) {
        (CustomAuth::Header { name }, Some(key)) => vec![(intern(&name.to_ascii_lowercase()), key)],
        (CustomAuth::Bearer, Some(_)) => vec![("authorization", bearer.as_deref().unwrap_or(""))],
        _ => Vec::new(),
    };
    let spec = RequestSpec {
        min_interval: Duration::from_secs(1),
        timeout: Duration::from_secs(30),
        retries: 1,
        headers: &headers,
        accept: "application/json, */*;q=0.5",
        ..RequestSpec::get(intern(&format!("custom.{}", id_of(source))), &url)
    };
    let response = threat::request(net, &spec, &source.name, cancel).await?;
    let artifact = threat::artifact(format!("GET {summary}"), &response);
    let body = match &response {
        Response::Found(fetched) => Some(fetched.body.as_slice()),
        Response::NotFound { .. } => None,
    };
    Ok(build_outcome(source, target, body, artifact))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ghost_core::custom_source::CustomField;
    use ghost_core::provenance::Reliability;

    use super::*;

    fn source(auth: CustomAuth) -> CustomSource {
        CustomSource {
            id: Some(3),
            name: "Mi API".into(),
            url_template: "https://api.example.com/v1/{kind}/{indicator}?full=1".into(),
            kinds: vec![IndicatorKind::Ip, IndicatorKind::Domain],
            auth,
            reliability: Reliability::C,
            fields: vec![
                CustomField {
                    label: "score".into(),
                    pointer: "/data/score".into(),
                },
                CustomField {
                    label: "tags".into(),
                    pointer: "/data/tags".into(),
                },
                CustomField {
                    label: "missing".into(),
                    pointer: "/nope".into(),
                },
            ],
        }
    }

    fn artifact() -> ArtifactDraft {
        ArtifactDraft {
            fetched_at: "2026-12-02T10:00:00Z".into(),
            request_summary: "GET x".into(),
            media_type: "application/json".into(),
            body: vec![],
        }
    }

    #[test]
    fn query_keys_never_reach_the_evidence() {
        let s = source(CustomAuth::Query {
            param: "key".into(),
        });
        let ip = Indicator::Ip("203.0.113.9".parse().unwrap());
        let (url, summary) = build_url(&s, &ip, Some("s3cr3t")).unwrap();
        assert_eq!(
            url,
            "https://api.example.com/v1/ip/203.0.113.9?full=1&key=s3cr3t"
        );
        assert!(!summary.contains("s3cr3t"));
        assert!(summary.ends_with("key=***") || summary.ends_with("key=%2A%2A%2A"));
        let (plain, same) = build_url(&source(CustomAuth::Bearer), &ip, Some("s3cr3t")).unwrap();
        assert_eq!(plain, same);
        assert!(!plain.contains("s3cr3t"));
    }

    #[test]
    fn extracts_only_the_defined_fields() {
        let s = source(CustomAuth::None);
        let target = EntityRef::domain("example.com").unwrap();
        let body = json!({"data": {"score": 87, "tags": ["c2", "c2", "botnet"], "secret": "x"}});
        let outcome = build_outcome(
            &s,
            &target,
            Some(&serde_json::to_vec(&body).unwrap()),
            artifact(),
        );
        let values: Vec<String> = outcome
            .observations
            .iter()
            .filter(|o| o.predicate == field_predicate(3))
            .map(|o| match &o.object {
                ObservationObject::Literal(v) => v.clone(),
                ObservationObject::Entity(e) => e.key(),
            })
            .collect();
        assert_eq!(values, ["score: 87", "tags: c2", "tags: botnet"]);
        assert_eq!(outcome.notes.len(), 1);
        assert_eq!(outcome.source.id, "custom.3");
        assert_eq!(outcome.source.url, "https://api.example.com");
        assert!(
            outcome
                .observations
                .iter()
                .all(|o| o.credibility == Credibility::CANNOT_JUDGE)
        );
    }

    #[test]
    fn not_found_and_non_json_are_recorded() {
        let s = source(CustomAuth::None);
        let target = EntityRef::ip("203.0.113.9").unwrap();
        let outcome = build_outcome(&s, &target, None, artifact());
        assert_eq!(outcome.observations.len(), 1);
        assert_eq!(
            outcome.observations[0].object,
            ObservationObject::Literal("not_found".into())
        );
        let html = build_outcome(&s, &target, Some(b"<html>"), artifact());
        assert_eq!(html.warnings.len(), 1);
    }

    #[test]
    fn interned_strings_are_reused() {
        assert!(std::ptr::eq(intern("custom.9"), intern("custom.9")));
    }
}
