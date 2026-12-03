//! Inventario de certificados de un dominio en Certificate Transparency.
//!
//! A diferencia de `ct.rs` (que solo extrae nombres para descubrir subdominios), aquí cada
//! certificado se descarga completo (DER) y se lee en local: se registra como entidad con su
//! emisor, titular, vigencia, clave y nombres cubiertos.
//!
//! CertSpotter es la fuente principal: devuelve el DER de cada emisión vigente en la misma
//! respuesta y el estado de revocación que conoce. crt.sh es la alternativa: su listado no
//! incluye el certificado, así que se descargan uno a uno solo los más recientes.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use base64::Engine as _;
use ghost_core::EntityRef;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net, NetError, RequestSpec};
use serde::Deserialize;
use serde_json::json;

use crate::ct::{CERTSPOTTER, CRTSH};
use crate::{SourceError, x509};

/// Máximo de certificados distintos registrados en una consulta.
pub const MAX_CERTIFICATES: usize = 2_000;
const CERTSPOTTER_MAX_PAGES: usize = 10;
/// crt.sh obliga a descargar cada certificado por separado: solo los más recientes.
pub const CRTSH_MAX_DOWNLOADS: usize = 25;

/// Certificados acumulados de una o varias respuestas.
#[derive(Debug, Default)]
pub struct Inventory {
    seen: BTreeSet<String>,
    observations: Vec<ObservationDraft>,
    unparsable: usize,
    hash_mismatch: usize,
    over_limit: usize,
    discarded: x509::Discarded,
}

/// Estado de revocación según el monitor de CT.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Revocation {
    pub time: Option<String>,
    pub reason: Option<serde_json::Value>,
    pub checked_at: Option<String>,
}

impl Inventory {
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Añade un certificado DER. `expected_sha256`: la huella que indica la fuente, para
    /// comprobar que el DER recibido es el que dice ser.
    fn add(
        &mut self,
        der: &[u8],
        expected_sha256: Option<&str>,
        revoked: Option<(bool, Revocation)>,
        ctx: x509::Context<'_>,
    ) {
        let cert = match x509::parse_der(der) {
            Ok(cert) => cert,
            Err(error) => {
                tracing::debug!(%error, "certificado ilegible en CT");
                self.unparsable += 1;
                return;
            }
        };
        if expected_sha256.is_some_and(|h| !h.eq_ignore_ascii_case(&cert.sha256)) {
            self.hash_mismatch += 1;
            return;
        }
        if self.seen.contains(&cert.sha256) {
            return;
        }
        if self.seen.len() >= MAX_CERTIFICATES {
            self.over_limit += 1;
            return;
        }
        let Ok(entity) = cert.entity() else {
            self.unparsable += 1;
            return;
        };
        self.seen.insert(cert.sha256.clone());
        let (observations, discarded) = x509::observations(&cert, &entity, ctx);
        self.observations.extend(observations);
        self.discarded.invalid += discarded.invalid;
        self.discarded.over_limit += discarded.over_limit;
        if let Some((revoked, detail)) = revoked {
            self.observations.push(ObservationDraft {
                subject: entity,
                predicate: x509::REVOKED,
                object: ObservationObject::Literal(revoked.to_string()),
                observed_at: ctx.observed_at.to_owned(),
                method: ctx.method,
                // Lo afirma el monitor, no la CA: probable.
                credibility: Credibility::PROBABLE,
                transformations: vec![],
                qualifiers: json!({
                    "time": detail.time,
                    "reason": detail.reason,
                    "checkedAt": detail.checked_at,
                }),
                artifact: ctx.artifact,
            });
        }
    }

    pub fn into_outcome(self, source: SourceInfo, artifacts: Vec<ArtifactDraft>) -> SourceOutcome {
        let mut warnings = Vec::new();
        let mut notes = Vec::new();
        if self.over_limit > 0 {
            warnings.push(ghost_core::tr!("Resultados truncados: {} certificados no registrados por superar el máximo de {MAX_CERTIFICATES}.", "Truncated results: {} certificates not recorded because they exceed the maximum of {MAX_CERTIFICATES}.",
                self.over_limit
            ));
        }
        if self.unparsable > 0 {
            warnings.push(ghost_core::tr!(
                "{} certificados no se pudieron leer y se han ignorado.",
                "{} certificates could not be read and were ignored.",
                self.unparsable
            ));
        }
        if self.hash_mismatch > 0 {
            warnings.push(ghost_core::tr!("{} certificados no coincidían con la huella indicada por la fuente y se han descartado.", "{} certificates did not match the fingerprint given by the source and were discarded.",
                self.hash_mismatch
            ));
        }
        if self.discarded.invalid > 0 {
            notes.push(ghost_core::tr!("{} nombres de los certificados no son dominios públicos válidos (nombres internos, sufijos públicos…) y no se han enlazado.", "{} certificate names are not valid public domains (internal names, public suffixes…) and were not linked.",
                self.discarded.invalid
            ));
        }
        if self.discarded.over_limit > 0 {
            notes.push(ghost_core::tr!(
                "{} nombres no enlazados por superar el máximo de {} por certificado.",
                "{} names not linked because they exceed the maximum of {} per certificate.",
                self.discarded.over_limit,
                x509::MAX_SAN
            ));
        }
        SourceOutcome {
            source,
            artifacts,
            observations: self.observations,
            warnings,
            notes,
        }
    }
}

// ── CertSpotter ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct Issuance {
    id: String,
    cert_sha256: Option<String>,
    cert_der: Option<String>,
    revoked: Option<bool>,
    #[serde(default)]
    revocation: Option<Revocation>,
}

/// Procesa una página. Devuelve el id de la última emisión (para paginar) o `None` si está
/// vacía.
pub fn parse_certspotter_page(
    body: &[u8],
    inventory: &mut Inventory,
    ctx: x509::Context<'_>,
) -> Result<Option<String>, SourceError> {
    let page: Vec<Issuance> = serde_json::from_slice(body)
        .map_err(|e| SourceError::Parse(format!("JSON de CertSpotter: {e}")))?;
    for issuance in &page {
        let Some(encoded) = &issuance.cert_der else {
            inventory.unparsable += 1;
            continue;
        };
        let Ok(der) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
            inventory.unparsable += 1;
            continue;
        };
        let revoked = issuance
            .revoked
            .map(|r| (r, issuance.revocation.clone().unwrap_or_default()));
        inventory.add(&der, issuance.cert_sha256.as_deref(), revoked, ctx);
    }
    Ok(page.last().map(|i| i.id.clone()))
}

pub async fn collect_certspotter(
    net: &Net,
    domain: &EntityRef,
    include_subdomains: bool,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let name = domain.canonical();
    let mut inventory = Inventory::default();
    let mut artifacts = Vec::new();
    let mut after: Option<String> = None;
    let mut warnings = Vec::new();

    for page in 0..CERTSPOTTER_MAX_PAGES {
        let mut url = format!(
            "https://api.certspotter.com/v1/issuances?domain={name}&include_subdomains={include_subdomains}&match_wildcards=true&expand=revocation&expand=cert_der"
        );
        if let Some(after) = &after {
            url.push_str("&after=");
            url.push_str(after);
        }
        let spec = RequestSpec {
            max_bytes: 32 * 1024 * 1024,
            timeout: Duration::from_secs(45),
            min_interval: Duration::from_secs(1),
            ..RequestSpec::get("certspotter", &url)
        };
        let fetched = match net.fetch(&spec, cancel).await {
            // Si falla una página posterior, se conserva lo obtenido y se avisa.
            Err(error) if page > 0 && !matches!(error, NetError::Cancelled) => {
                warnings.push(ghost_core::tr!(
                    "Resultados incompletos: la página {} de CertSpotter falló ({error}).",
                    "Incomplete results: CertSpotter page {} failed ({error}).",
                    page + 1
                ));
                break;
            }
            other => other?,
        };
        let index = artifacts.len();
        let ctx = x509::Context {
            observed_at: &fetched.fetched_at,
            method: "ct-certspotter-certificates",
            artifact: Some(index),
        };
        let last = parse_certspotter_page(&fetched.body, &mut inventory, ctx)?;
        artifacts.push(ArtifactDraft {
            fetched_at: fetched.fetched_at.clone(),
            request_summary: format!("GET {url}"),
            media_type: "application/json".into(),
            body: fetched.body,
        });
        match last {
            Some(id) => after = Some(id),
            None => break,
        }
        if page + 1 == CERTSPOTTER_MAX_PAGES {
            warnings.push(ghost_core::tr!(
                "Se consultaron solo las primeras {CERTSPOTTER_MAX_PAGES} páginas de CertSpotter.",
                "Only the first {CERTSPOTTER_MAX_PAGES} CertSpotter pages were queried."
            ));
        }
    }
    let mut outcome = inventory.into_outcome(CERTSPOTTER, artifacts);
    outcome.warnings.splice(0..0, warnings);
    outcome
        .notes
        .push("CertSpotter solo lista certificados vigentes (no caducados).".into());
    Ok(outcome)
}

// ── crt.sh ──────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct CrtShRow {
    id: u64,
    not_before: Option<String>,
}

/// Ids de los certificados del listado, del más reciente al más antiguo, sin repetir.
pub fn crtsh_ids(bodies: &[&[u8]]) -> Result<Vec<u64>, SourceError> {
    let mut by_id: BTreeMap<u64, String> = BTreeMap::new();
    for body in bodies {
        let rows: Vec<CrtShRow> = serde_json::from_slice(body)
            .map_err(|e| SourceError::Parse(format!("JSON de crt.sh: {e}")))?;
        for row in rows {
            by_id.insert(row.id, row.not_before.unwrap_or_default());
        }
    }
    let mut ids: Vec<(u64, String)> = by_id.into_iter().collect();
    // RFC 3339 sin zona: el orden lexicográfico coincide con el temporal.
    ids.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.cmp(&a.0)));
    Ok(ids.into_iter().map(|(id, _)| id).collect())
}

pub async fn collect_crtsh(
    net: &Net,
    domain: &EntityRef,
    include_subdomains: bool,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let name = domain.canonical();
    let mut queries = vec![name.to_owned()];
    if include_subdomains {
        queries.push(format!("%25.{name}"));
    }
    let mut artifacts = Vec::new();
    for query in &queries {
        let url = format!("https://crt.sh/?q={query}&output=json&exclude=expired&deduplicate=Y");
        let spec = RequestSpec {
            max_bytes: 64 * 1024 * 1024,
            timeout: Duration::from_secs(90),
            retries: 2,
            min_interval: Duration::from_secs(5),
            ..RequestSpec::get("crtsh", &url)
        };
        let fetched = net.fetch(&spec, cancel).await?;
        artifacts.push(ArtifactDraft {
            fetched_at: fetched.fetched_at,
            request_summary: format!("GET {url}"),
            media_type: "application/json".into(),
            body: fetched.body,
        });
    }
    let bodies: Vec<&[u8]> = artifacts.iter().map(|a| a.body.as_slice()).collect();
    let ids = crtsh_ids(&bodies)?;

    let mut inventory = Inventory::default();
    let mut failed = 0_usize;
    let mut first_error = None;
    for id in ids.iter().take(CRTSH_MAX_DOWNLOADS) {
        let url = format!("https://crt.sh/?d={id}");
        let spec = RequestSpec {
            accept: "application/x-pem-file, */*",
            max_bytes: 256 * 1024,
            timeout: Duration::from_secs(30),
            retries: 1,
            min_interval: Duration::from_secs(1),
            ..RequestSpec::get("crtsh-cert", &url)
        };
        let fetched = match net.fetch(&spec, cancel).await {
            Ok(fetched) => fetched,
            Err(NetError::Cancelled) => return Err(NetError::Cancelled.into()),
            Err(error) => {
                failed += 1;
                first_error.get_or_insert(error);
                continue;
            }
        };
        let Ok(chain) = x509::parse_pem_chain(&fetched.body) else {
            failed += 1;
            continue;
        };
        let index = artifacts.len();
        for der in &chain {
            inventory.add(
                der,
                None,
                None,
                x509::Context {
                    observed_at: &fetched.fetched_at,
                    method: "ct-crtsh-certificates",
                    artifact: Some(index),
                },
            );
        }
        artifacts.push(ArtifactDraft {
            fetched_at: fetched.fetched_at,
            request_summary: format!("GET {url}"),
            media_type: "application/x-pem-file".into(),
            body: fetched.body,
        });
    }
    let attempted = ids.len().min(CRTSH_MAX_DOWNLOADS);
    if attempted > 0 && failed == attempted {
        return Err(SourceError::AllFailed(match first_error {
            Some(error) => ghost_core::tr!(
                "ningún certificado de crt.sh se pudo descargar ({error})",
                "no crt.sh certificate could be downloaded ({error})"
            ),
            None => ghost_core::tr!(
                "ningún certificado de crt.sh se pudo leer",
                "no crt.sh certificate could be read"
            ),
        }));
    }
    let mut outcome = inventory.into_outcome(CRTSH, artifacts);
    if ids.len() > CRTSH_MAX_DOWNLOADS {
        outcome.warnings.push(ghost_core::tr!("crt.sh lista {} certificados vigentes; solo se descargaron los {CRTSH_MAX_DOWNLOADS} más recientes.", "crt.sh lists {} current certificates; only the {CRTSH_MAX_DOWNLOADS} most recent were downloaded.",
            ids.len()
        ));
    }
    if failed > 0 {
        outcome.warnings.push(ghost_core::tr!(
            "{failed} certificados de crt.sh no se pudieron descargar.",
            "{failed} crt.sh certificates could not be downloaded."
        ));
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::tests::example_der;

    const PAGE: &[u8] = include_bytes!("../tests/fixtures/certspotter-page.json");

    fn ctx() -> x509::Context<'static> {
        x509::Context {
            observed_at: "2026-12-01T10:00:00Z",
            method: "test",
            artifact: Some(0),
        }
    }

    #[test]
    fn certspotter_page_yields_certificates_with_revocation() {
        let mut inventory = Inventory::default();
        let last = parse_certspotter_page(PAGE, &mut inventory, ctx()).unwrap();
        assert!(last.is_some());
        assert_eq!(inventory.len(), 2);
        let outcome = inventory.into_outcome(CERTSPOTTER, vec![]);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let revoked: Vec<_> = outcome
            .observations
            .iter()
            .filter(|o| o.predicate == x509::REVOKED)
            .collect();
        assert_eq!(revoked.len(), 2);
        assert_eq!(revoked[0].credibility, Credibility::PROBABLE);
        assert_eq!(
            parse_certspotter_page(b"[]", &mut Inventory::default(), ctx()).unwrap(),
            None
        );
    }

    #[test]
    fn mismatched_or_duplicate_certificates_are_not_recorded_twice() {
        let der = example_der();
        let mut inventory = Inventory::default();
        inventory.add(&der, Some("00"), None, ctx());
        assert!(inventory.is_empty());
        inventory.add(&der, None, None, ctx());
        inventory.add(&der, None, None, ctx());
        inventory.add(b"basura", None, None, ctx());
        assert_eq!(inventory.len(), 1);
        let outcome = inventory.into_outcome(CRTSH, vec![]);
        assert_eq!(outcome.warnings.len(), 2, "{:?}", outcome.warnings);
    }

    #[test]
    fn crtsh_ids_are_unique_and_newest_first() {
        let a = br#"[{"id": 1, "not_before": "2024-01-01T00:00:00"}, {"id": 2, "not_before": "2025-01-01T00:00:00"}]"#;
        let b = br#"[{"id": 2, "not_before": "2025-01-01T00:00:00"}, {"id": 3, "not_before": "2023-01-01T00:00:00"}]"#;
        assert_eq!(crtsh_ids(&[a, b]).unwrap(), [2, 1, 3]);
        assert!(crtsh_ids(&[b"<html>"]).is_err());
    }
}
