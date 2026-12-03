//! Subdominios por Certificate Transparency.
//!
//! crt.sh es la fuente principal y CertSpotter la alternativa cuando crt.sh falla (es habitual
//! que responda con 502 o agote el tiempo). Ambas indexan los mismos logs públicos, así que
//! pertenecen al mismo grupo de independencia y no se corroboran entre sí.
//!
//! Que un nombre aparezca en un certificado demuestra que se emitió un certificado para él, no
//! que exista hoy en DNS: por eso la relación es «aparece en CT como subdominio de».

use std::collections::BTreeMap;
use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::entity::is_within;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde::Deserialize;
use serde_json::json;

use crate::SourceError;

pub const CRTSH: SourceInfo = SourceInfo {
    id: "crtsh",
    name: "crt.sh (Certificate Transparency)",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "ct",
    url: "https://crt.sh",
};

pub const CERTSPOTTER: SourceInfo = SourceInfo {
    id: "certspotter",
    name: "CertSpotter (Certificate Transparency)",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "ct",
    url: "https://sslmate.com/certspotter/",
};

/// Máximo de subdominios distintos que se registran en una consulta.
pub const MAX_NAMES: usize = 10_000;
const CERTSPOTTER_MAX_PAGES: usize = 10;

/// Nombres agregados a partir de los certificados.
#[derive(Debug, Default, Clone)]
pub struct NameStats {
    pub certificates: u32,
    pub first_not_before: Option<String>,
    pub last_not_after: Option<String>,
    pub wildcard: bool,
}

#[derive(Debug, Default)]
pub struct Aggregation {
    pub names: BTreeMap<String, NameStats>,
    /// Valores que no son nombres de dominio (p. ej. direcciones de correo en el SAN).
    pub invalid: usize,
    /// Nombres válidos no registrados por superar `MAX_NAMES`.
    pub over_limit: usize,
}

impl Aggregation {
    fn add(&mut self, parent: &str, raw: &str, not_before: Option<&str>, not_after: Option<&str>) {
        let raw = raw.trim();
        let (wildcard, candidate) = match raw.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, raw),
        };
        let Ok(entity) = EntityRef::domain(candidate) else {
            self.invalid += 1;
            return;
        };
        let name = entity.canonical();
        if name == parent || !is_within(name, parent) {
            return;
        }
        if !self.names.contains_key(name) && self.names.len() >= MAX_NAMES {
            self.over_limit += 1;
            return;
        }
        let stats = self.names.entry(name.to_owned()).or_default();
        stats.certificates += 1;
        stats.wildcard |= wildcard;
        // RFC 3339 / ISO 8601: el orden lexicográfico coincide con el temporal.
        if let Some(nb) = not_before
            && stats
                .first_not_before
                .as_deref()
                .is_none_or(|current| nb < current)
        {
            stats.first_not_before = Some(nb.to_owned());
        }
        if let Some(na) = not_after
            && stats
                .last_not_after
                .as_deref()
                .is_none_or(|current| na > current)
        {
            stats.last_not_after = Some(na.to_owned());
        }
    }

    fn into_outcome(
        self,
        source: SourceInfo,
        parent: &EntityRef,
        observed_at: &str,
        method: &'static str,
        artifacts: Vec<ArtifactDraft>,
    ) -> SourceOutcome {
        let mut warnings = Vec::new();
        let mut notes = Vec::new();
        if self.over_limit > 0 {
            warnings.push(ghost_core::tr!("Resultados truncados: {} nombres no registrados por superar el máximo de {MAX_NAMES}.", "Truncated results: {} names not recorded because they exceed the maximum of {MAX_NAMES}.",
                self.over_limit
            ));
        }
        if self.invalid > 0 {
            notes.push(ghost_core::tr!("{} valores de los certificados no son nombres de dominio (p. ej. direcciones de correo) y se han ignorado.", "{} certificate values are not domain names (e.g. email addresses) and were ignored.",
                self.invalid
            ));
        }
        let observations = self
            .names
            .into_iter()
            .filter_map(|(name, stats)| {
                let entity = EntityRef::domain(&name).ok()?;
                let mut transformations = vec!["name-normalize"];
                if stats.wildcard {
                    transformations.push("strip-wildcard");
                }
                Some(ObservationDraft {
                    subject: entity,
                    predicate: Predicate::CT_SUBDOMAIN_OF,
                    object: ObservationObject::Entity(parent.clone()),
                    observed_at: observed_at.to_owned(),
                    method,
                    credibility: Credibility::PROBABLE,
                    transformations,
                    qualifiers: json!({
                        "certificates": stats.certificates,
                        "firstNotBefore": stats.first_not_before,
                        "lastNotAfter": stats.last_not_after,
                        "wildcard": stats.wildcard,
                    }),
                    artifact: Some(0),
                })
            })
            .collect();
        SourceOutcome {
            source,
            artifacts,
            observations,
            warnings,
            notes,
        }
    }
}

// ── crt.sh ──────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct CrtShEntry {
    name_value: String,
    not_before: Option<String>,
    not_after: Option<String>,
}

pub fn parse_crtsh(parent: &str, body: &[u8]) -> Result<Aggregation, SourceError> {
    let entries: Vec<CrtShEntry> = serde_json::from_slice(body)
        .map_err(|e| SourceError::Parse(format!("JSON de crt.sh: {e}")))?;
    let mut aggregation = Aggregation::default();
    for entry in &entries {
        for name in entry.name_value.lines() {
            aggregation.add(
                parent,
                name,
                entry.not_before.as_deref(),
                entry.not_after.as_deref(),
            );
        }
    }
    Ok(aggregation)
}

pub async fn collect_crtsh(
    net: &Net,
    domain: &EntityRef,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let parent = domain.canonical();
    let url = format!("https://crt.sh/?q=%25.{parent}&output=json");
    let spec = RequestSpec {
        max_bytes: 64 * 1024 * 1024,
        timeout: Duration::from_secs(90),
        retries: 2,
        min_interval: Duration::from_secs(5),
        ..RequestSpec::get("crtsh", &url)
    };
    let fetched = net.fetch(&spec, cancel).await?;
    let aggregation = parse_crtsh(parent, &fetched.body)?;
    let artifact = ArtifactDraft {
        fetched_at: fetched.fetched_at.clone(),
        request_summary: format!("GET {url}"),
        media_type: "application/json".into(),
        body: fetched.body,
    };
    Ok(aggregation.into_outcome(
        CRTSH,
        domain,
        &fetched.fetched_at,
        "ct-crtsh-search",
        vec![artifact],
    ))
}

// ── CertSpotter ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct Issuance {
    id: String,
    #[serde(default)]
    dns_names: Vec<String>,
    not_before: Option<String>,
    not_after: Option<String>,
}

/// Devuelve el id de la última emisión (para paginar) o `None` si la página está vacía.
pub fn parse_certspotter_page(
    parent: &str,
    body: &[u8],
    aggregation: &mut Aggregation,
) -> Result<Option<String>, SourceError> {
    let page: Vec<Issuance> = serde_json::from_slice(body)
        .map_err(|e| SourceError::Parse(format!("JSON de CertSpotter: {e}")))?;
    for issuance in &page {
        for name in &issuance.dns_names {
            aggregation.add(
                parent,
                name,
                issuance.not_before.as_deref(),
                issuance.not_after.as_deref(),
            );
        }
    }
    Ok(page.last().map(|i| i.id.clone()))
}

pub async fn collect_certspotter(
    net: &Net,
    domain: &EntityRef,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let parent = domain.canonical();
    let mut aggregation = Aggregation::default();
    let mut artifacts = Vec::new();
    let mut after: Option<String> = None;
    let mut observed_at = String::new();

    for page in 0..CERTSPOTTER_MAX_PAGES {
        let mut url = format!(
            "https://api.certspotter.com/v1/issuances?domain={parent}&include_subdomains=true&expand=dns_names"
        );
        if let Some(after) = &after {
            url.push_str("&after=");
            url.push_str(after);
        }
        let spec = RequestSpec {
            max_bytes: 16 * 1024 * 1024,
            timeout: Duration::from_secs(30),
            min_interval: Duration::from_secs(1),
            ..RequestSpec::get("certspotter", &url)
        };
        let fetched = match net.fetch(&spec, cancel).await {
            // Si una página posterior falla, se conserva lo ya obtenido y se avisa.
            Err(error) if page > 0 && !matches!(error, ghost_net::NetError::Cancelled) => {
                let mut outcome = aggregation.into_outcome(
                    CERTSPOTTER,
                    domain,
                    &observed_at,
                    "ct-certspotter-api",
                    artifacts,
                );
                outcome.warnings.push(ghost_core::tr!(
                    "Resultados incompletos: la página {} falló ({error}).",
                    "Incomplete results: page {} failed ({error}).",
                    page + 1
                ));
                return Ok(outcome);
            }
            other => other?,
        };
        if observed_at.is_empty() {
            observed_at.clone_from(&fetched.fetched_at);
        }
        let last = parse_certspotter_page(parent, &fetched.body, &mut aggregation)?;
        artifacts.push(ArtifactDraft {
            fetched_at: fetched.fetched_at,
            request_summary: format!("GET {url}"),
            media_type: "application/json".into(),
            body: fetched.body,
        });
        match last {
            Some(id) => after = Some(id),
            None => break,
        }
        if page + 1 == CERTSPOTTER_MAX_PAGES {
            let mut outcome = aggregation.into_outcome(
                CERTSPOTTER,
                domain,
                &observed_at,
                "ct-certspotter-api",
                artifacts,
            );
            outcome.warnings.push(ghost_core::tr!(
                "Se consultaron solo las primeras {CERTSPOTTER_MAX_PAGES} páginas de CertSpotter.",
                "Only the first {CERTSPOTTER_MAX_PAGES} CertSpotter pages were queried."
            ));
            return Ok(outcome);
        }
    }
    Ok(aggregation.into_outcome(
        CERTSPOTTER,
        domain,
        &observed_at,
        "ct-certspotter-api",
        artifacts,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crtsh_names_are_deduplicated_and_scoped() {
        let body = br#"[
          {"name_value": "www.example.com\nexample.com", "not_before": "2024-01-01T00:00:00", "not_after": "2024-04-01T00:00:00"},
          {"name_value": "*.API.example.com", "not_before": "2023-06-01T00:00:00", "not_after": "2025-06-01T00:00:00"},
          {"name_value": "WWW.example.com", "not_before": "2022-01-01T00:00:00", "not_after": "2022-04-01T00:00:00"},
          {"name_value": "badexample.com\nevil.com\nbad name.example.com"}
        ]"#;
        let agg = parse_crtsh("example.com", body).unwrap();
        let names: Vec<_> = agg.names.keys().cloned().collect();
        assert_eq!(names, ["api.example.com", "www.example.com"]);

        let www = &agg.names["www.example.com"];
        assert_eq!(www.certificates, 2);
        assert_eq!(www.first_not_before.as_deref(), Some("2022-01-01T00:00:00"));
        assert_eq!(www.last_not_after.as_deref(), Some("2024-04-01T00:00:00"));
        assert!(agg.names["api.example.com"].wildcard);
        assert_eq!(agg.invalid, 1);
    }

    #[test]
    fn observations_point_to_the_queried_domain() {
        let parent = EntityRef::domain("example.com").unwrap();
        let agg = parse_crtsh("example.com", br#"[{"name_value": "*.dev.example.com"}]"#).unwrap();
        let outcome = agg.into_outcome(CRTSH, &parent, "t", "ct-crtsh-search", vec![]);
        let obs = &outcome.observations[0];
        assert_eq!(obs.subject.canonical(), "dev.example.com");
        assert_eq!(obs.object, ObservationObject::Entity(parent));
        assert!(obs.transformations.contains(&"strip-wildcard"));
    }

    #[test]
    fn crtsh_html_error_page_is_a_parse_error() {
        assert!(matches!(
            parse_crtsh("example.com", b"<html>502</html>"),
            Err(SourceError::Parse(_))
        ));
    }

    #[test]
    fn certspotter_pages_report_last_id() {
        let mut agg = Aggregation::default();
        let body = br#"[{"id": "11", "dns_names": ["a.example.com"]}, {"id": "12", "dns_names": ["b.example.com"]}]"#;
        let last = parse_certspotter_page("example.com", body, &mut agg).unwrap();
        assert_eq!(last.as_deref(), Some("12"));
        assert_eq!(agg.names.len(), 2);
        assert_eq!(
            parse_certspotter_page("example.com", b"[]", &mut agg).unwrap(),
            None
        );
    }
}
