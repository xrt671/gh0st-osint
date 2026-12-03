//! abuse.ch: URLhaus (URLs que distribuyen malware), ThreatFox (indicadores de compromiso) y
//! MalwareBazaar (muestras de malware).
//!
//! - Una sola Auth-Key gratuita del usuario para los tres servicios (cabecera `Auth-Key`).
//! - IP y dominio: URLhaus `host` y ThreatFox `search_ioc`. Hash: MalwareBazaar `get_info` y
//!   ThreatFox `search_hash`.
//! - **Nunca se descargan muestras.** Las URLs maliciosas se guardan como texto (la interfaz las
//!   muestra desactivadas, sin enlace).
//! - No se guardan los nombres de quienes informan.

use std::net::IpAddr;
use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, Predicate, Reliability, SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::{Value, json};

use crate::threat::{
    self, Indicator, MAX_ITEMS, Observations, Response, Verdict, int, strings, text,
};
use crate::{SourceError, excerpt};

pub const SOURCE: SourceInfo = SourceInfo {
    id: "abusech",
    name: "abuse.ch",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "abusech",
    url: "https://abuse.ch",
};

/// URLs del host registradas en URLhaus (recuento), con estado y listas de bloqueo.
pub const URLHAUS_URLS: Predicate = Predicate::new("threat.urlhaus.urls", None);
/// URL maliciosa del host (texto; nunca se visita).
pub const URLHAUS_URL: Predicate = Predicate::new("threat.urlhaus.url", None);
/// Inclusión en una lista de bloqueo consultada por URLhaus (Spamhaus DBL, SURBL).
pub const URLHAUS_BLOCKLIST: Predicate = Predicate::new("threat.urlhaus.blocklist", None);
/// Indicador de ThreatFox (tipo de amenaza), con malware, confianza y fechas.
pub const THREATFOX_IOC: Predicate = Predicate::new("threat.threatfox.ioc", None);
/// Muestra en MalwareBazaar (tipo de archivo), con nombre, tamaño, fechas y firma.
pub const BAZAAR_SAMPLE: Predicate = Predicate::new("threat.bazaar.sample", None);

/// Respuesta de un servicio: el artefacto y el cuerpo, o el error.
pub type Fetch = Result<(ArtifactDraft, Vec<u8>), SourceError>;

const URLHAUS_METHOD: &str = "abusech-urlhaus-host";
const THREATFOX_METHOD: &str = "abusech-threatfox-search";
const BAZAAR_METHOD: &str = "abusech-malwarebazaar-get-info";
const MIN_INTERVAL: Duration = Duration::from_secs(1);

/// Resultado de uno de los servicios: sus observaciones y su veredicto.
struct Part {
    verdict: Option<(Verdict, String)>,
}

fn spec<'a>(
    url: &'a str,
    body: (&'static str, Vec<u8>),
    headers: &'a [(&'static str, &'a str)],
) -> RequestSpec<'a> {
    RequestSpec {
        body: Some(body),
        min_interval: MIN_INTERVAL,
        retries: 1,
        headers,
        ..RequestSpec::get("abusech", url)
    }
}

fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
        .into_bytes()
}

/// `query_status` de abuse.ch: `ok`, o un código de «sin resultados», o un error.
fn query_status(json: &Value, service: &str) -> Result<bool, SourceError> {
    match json["query_status"].as_str() {
        Some("ok") => Ok(true),
        Some("no_results" | "no_result" | "hash_not_found" | "not_found") => Ok(false),
        Some(other) => Err(SourceError::Unsupported(ghost_core::tr!(
            "{service} respondió «{}»",
            "{service} answered “{}”",
            excerpt(other, 80)
        ))),
        None => Err(SourceError::Parse(format!("{service}: falta query_status"))),
    }
}

// ── URLhaus ────────────────────────────────────────────────────────────────────────────

fn parse_urlhaus(
    obs: &mut Observations,
    json: &Value,
    artifact: usize,
) -> Result<Part, SourceError> {
    if !query_status(json, "URLhaus")? {
        return Ok(Part {
            verdict: Some((
                Verdict::NoReports,
                ghost_core::tr!("URLhaus: sin URLs maliciosas", "URLhaus: no malicious URLs"),
            )),
        });
    }
    let urls = json["urls"].as_array().cloned().unwrap_or_default();
    let count = int(&json["url_count"]).unwrap_or(urls.len() as i64);
    let online = urls
        .iter()
        .filter(|u| u["url_status"].as_str() == Some("online"))
        .count();
    obs.literal(
        URLHAUS_URLS,
        count.to_string(),
        json!({
            "online": online,
            "firstSeen": text(&json["firstseen"]),
            "reference": text(&json["urlhaus_reference"]),
        }),
        artifact,
    );
    let mut listed = Vec::new();
    if let Some(lists) = json["blacklists"].as_object() {
        for (list, status) in lists {
            let Some(status) = text(status) else { continue };
            if status != "not listed" {
                listed.push(list.clone());
                obs.literal(
                    URLHAUS_BLOCKLIST,
                    list.clone(),
                    json!({ "status": status }),
                    artifact,
                );
            }
        }
    }
    for url in urls.iter().take(MAX_ITEMS) {
        let Some(value) = text(&url["url"]) else {
            continue;
        };
        let tags = strings(&url["tags"]);
        obs.literal(
            URLHAUS_URL,
            excerpt(&value, 500),
            json!({
                "status": text(&url["url_status"]),
                "threat": text(&url["threat"]),
                "dateAdded": text(&url["date_added"]),
                "tags": tags,
            }),
            artifact,
        );
        obs.tags(tags.iter().map(String::as_str), artifact);
    }
    let verdict = if online > 0 || !listed.is_empty() {
        (
            Verdict::Malicious,
            format!("URLhaus: {count} URLs de malware, {online} activas"),
        )
    } else if count > 0 {
        (
            Verdict::Suspicious,
            format!("URLhaus: {count} URLs de malware, ninguna activa"),
        )
    } else {
        (
            Verdict::NoReports,
            ghost_core::tr!("URLhaus: sin URLs maliciosas", "URLhaus: no malicious URLs"),
        )
    };
    Ok(Part {
        verdict: Some(verdict),
    })
}

// ── ThreatFox ──────────────────────────────────────────────────────────────────────────

/// Host de un IOC de ThreatFox (`ip:port`, dominio o URL).
fn ioc_host(ioc: &str, ioc_type: &str) -> Option<String> {
    match ioc_type {
        "ip:port" => {
            let host = ioc.rsplit_once(':').map_or(ioc, |(h, _)| h);
            let host = host.trim_start_matches('[').trim_end_matches(']');
            host.parse::<IpAddr>().ok().map(|ip| ip.to_string())
        }
        "domain" => Some(ioc.trim().trim_end_matches('.').to_lowercase()),
        "url" => url::Url::parse(ioc).ok().and_then(|u| {
            u.host_str()
                .map(|h| h.trim_matches(['[', ']']).to_lowercase())
        }),
        _ => None,
    }
}

/// ¿El IOC se refiere a este indicador? `search_ioc` hace coincidencias parciales.
fn ioc_matches(entry: &Value, indicator: &Indicator) -> bool {
    let (Some(ioc), Some(ioc_type)) = (entry["ioc"].as_str(), entry["ioc_type"].as_str()) else {
        return false;
    };
    match indicator {
        Indicator::Hash { .. } => true,
        other => ioc_host(ioc, ioc_type).is_some_and(|h| h == other.value()),
    }
}

fn parse_threatfox(
    obs: &mut Observations,
    json: &Value,
    indicator: &Indicator,
    artifact: usize,
) -> Result<Part, SourceError> {
    if !query_status(json, "ThreatFox")? {
        return Ok(Part {
            verdict: Some((
                Verdict::NoReports,
                ghost_core::tr!("ThreatFox: sin indicadores", "ThreatFox: no indicators"),
            )),
        });
    }
    let entries: Vec<&Value> = json["data"]
        .as_array()
        .map(|d| d.iter().filter(|e| ioc_matches(e, indicator)).collect())
        .unwrap_or_default();
    let mut best_confidence = 0;
    for entry in entries.iter().take(MAX_ITEMS) {
        let threat_type = text(&entry["threat_type_desc"])
            .or_else(|| text(&entry["threat_type"]))
            .unwrap_or_else(|| "IOC".into());
        let malware = text(&entry["malware_printable"]);
        let confidence = int(&entry["confidence_level"]).unwrap_or(0);
        best_confidence = best_confidence.max(confidence);
        let tags = strings(&entry["tags"]);
        obs.literal(
            THREATFOX_IOC,
            threat_type,
            json!({
                "ioc": text(&entry["ioc"]),
                "iocType": text(&entry["ioc_type"]),
                "malware": malware,
                "aliases": text(&entry["malware_alias"]),
                "confidence": confidence,
                "firstSeen": text(&entry["first_seen"]),
                "lastSeen": text(&entry["last_seen"]),
                "reference": text(&entry["reference"]),
                "id": text(&entry["id"]),
            }),
            artifact,
        );
        if let Some(name) = malware.filter(|m| !m.eq_ignore_ascii_case("unknown malware")) {
            obs.malware(&name, Credibility::PROBABLE, artifact);
        }
        obs.tags(tags.iter().map(String::as_str), artifact);
    }
    let verdict = match entries.len() {
        0 => (
            Verdict::NoReports,
            ghost_core::tr!("ThreatFox: sin indicadores", "ThreatFox: no indicators"),
        ),
        n if best_confidence >= 50 => (
            Verdict::Malicious,
            ghost_core::tr!(
                "ThreatFox: {n} indicadores (confianza hasta {best_confidence} %)",
                "ThreatFox: {n} indicators (confidence up to {best_confidence}%)"
            ),
        ),
        n => (
            Verdict::Suspicious,
            ghost_core::tr!(
                "ThreatFox: {n} indicadores de baja confianza",
                "ThreatFox: {n} low-confidence indicators"
            ),
        ),
    };
    Ok(Part {
        verdict: Some(verdict),
    })
}

// ── MalwareBazaar ──────────────────────────────────────────────────────────────────────

fn parse_bazaar(
    obs: &mut Observations,
    json: &Value,
    artifact: usize,
) -> Result<Part, SourceError> {
    if !query_status(json, "MalwareBazaar")? {
        return Ok(Part {
            verdict: Some((
                Verdict::NoReports,
                "MalwareBazaar: no es una muestra conocida".into(),
            )),
        });
    }
    let Some(sample) = json["data"].as_array().and_then(|d| d.first()) else {
        return Err(SourceError::Parse("MalwareBazaar: falta data".into()));
    };
    let signature = text(&sample["signature"]);
    obs.literal(
        BAZAAR_SAMPLE,
        text(&sample["file_type"]).unwrap_or_else(|| "?".into()),
        json!({
            "fileName": text(&sample["file_name"]),
            "fileSize": int(&sample["file_size"]),
            "mime": text(&sample["file_type_mime"]),
            "firstSeen": text(&sample["first_seen"]),
            "lastSeen": text(&sample["last_seen"]),
            "signature": signature,
            "deliveryMethod": text(&sample["delivery_method"]),
            "sha256": text(&sample["sha256_hash"]),
            "sha1": text(&sample["sha1_hash"]),
            "md5": text(&sample["md5_hash"]),
        }),
        artifact,
    );
    if let Some(name) = &signature {
        obs.malware(name, Credibility::PROBABLE, artifact);
    }
    let tags = strings(&sample["tags"]);
    obs.tags(tags.iter().map(String::as_str), artifact);
    if let Some(sha256) = sample["sha256_hash"].as_str() {
        obs.hash_of(sha256, artifact);
    }
    let reason = match signature {
        Some(s) => format!("MalwareBazaar: muestra de malware ({s})"),
        None => "MalwareBazaar: muestra de malware".into(),
    };
    Ok(Part {
        verdict: Some((Verdict::Malicious, reason)),
    })
}

// ── Recolección ────────────────────────────────────────────────────────────────────────

/// Combina los veredictos de los servicios: el más grave, con todos los motivos.
fn combine(parts: &[Part]) -> Option<(Verdict, String)> {
    let verdicts: Vec<&(Verdict, String)> =
        parts.iter().filter_map(|p| p.verdict.as_ref()).collect();
    let worst = verdicts.iter().map(|(v, _)| *v).min()?;
    let reason = verdicts
        .iter()
        .map(|(_, r)| r.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    Some((worst, reason))
}

/// Construye el resultado a partir de las respuestas ya descargadas. Cada elemento de
/// `responses` es `(servicio, artefacto, cuerpo o error)`.
pub fn build_outcome(
    target: &EntityRef,
    responses: Vec<(&'static str, Fetch)>,
) -> Result<SourceOutcome, SourceError> {
    let indicator = Indicator::from_entity(target).ok_or_else(|| {
        SourceError::Unsupported(ghost_core::tr!(
            "abuse.ch no admite este tipo",
            "abuse.ch does not support this type"
        ))
    })?;
    let observed_at = responses
        .iter()
        .find_map(|(_, r)| r.as_ref().ok().map(|(a, _)| a.fetched_at.clone()))
        .unwrap_or_else(ghost_net::now);
    let mut obs = Observations::new(target, &observed_at, URLHAUS_METHOD);
    let mut artifacts = Vec::new();
    let mut parts = Vec::new();
    let mut warnings = Vec::new();
    let mut first_error = None;
    for (service, response) in responses {
        let parsed = response.and_then(|(artifact, body)| {
            let index = artifacts.len();
            artifacts.push(artifact);
            let json = threat::parse_json(&body, service)?;
            match service {
                "URLhaus" => {
                    obs.method = URLHAUS_METHOD;
                    parse_urlhaus(&mut obs, &json, index)
                }
                "ThreatFox" => {
                    obs.method = THREATFOX_METHOD;
                    parse_threatfox(&mut obs, &json, &indicator, index)
                }
                _ => {
                    obs.method = BAZAAR_METHOD;
                    parse_bazaar(&mut obs, &json, index)
                }
            }
        });
        match parsed {
            Ok(part) => parts.push(part),
            Err(error) => {
                warnings.push(format!("{service}: {error}"));
                first_error.get_or_insert(error);
            }
        }
    }
    if parts.is_empty() {
        return Err(match first_error {
            Some(e @ SourceError::Unsupported(_)) => e,
            Some(e) => SourceError::AllFailed(e.to_string()),
            None => SourceError::AllFailed(ghost_core::tr!("sin consultas", "no queries")),
        });
    }
    if let Some((verdict, reason)) = combine(&parts) {
        obs.method = "abusech-combined-verdict";
        obs.verdict(verdict, reason, 0);
    }
    Ok(SourceOutcome {
        source: SOURCE,
        artifacts,
        observations: obs.items,
        warnings,
        notes: Vec::new(),
    })
}

async fn post(
    net: &Net,
    url: &str,
    body: (&'static str, Vec<u8>),
    summary: String,
    service: &'static str,
    auth_key: &str,
    cancel: &CancellationToken,
) -> Fetch {
    let headers = [("Auth-Key", auth_key)];
    let spec = spec(url, body, &headers);
    let response = threat::request(net, &spec, service, cancel).await?;
    let artifact = threat::artifact(summary, &response);
    match response {
        Response::Found(fetched) => Ok((artifact, fetched.body)),
        Response::NotFound { .. } => Err(SourceError::Unsupported(ghost_core::tr!(
            "{service} respondió 404",
            "{service} answered 404"
        ))),
    }
}

pub async fn collect(
    net: &Net,
    target: &EntityRef,
    auth_key: &str,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let indicator = Indicator::from_entity(target).ok_or_else(|| {
        SourceError::Unsupported(ghost_core::tr!(
            "abuse.ch no admite este tipo",
            "abuse.ch does not support this type"
        ))
    })?;
    let value = indicator.value();
    let mut responses = Vec::new();
    match &indicator {
        Indicator::Ip(_) | Indicator::Domain(_) => {
            let url = "https://urlhaus-api.abuse.ch/v1/host/";
            responses.push((
                "URLhaus",
                post(
                    net,
                    url,
                    (
                        "application/x-www-form-urlencoded",
                        form(&[("host", &value)]),
                    ),
                    format!("POST {url} host={value}"),
                    "URLhaus",
                    auth_key,
                    cancel,
                )
                .await,
            ));
            if cancel.is_cancelled() {
                return Err(SourceError::Net(ghost_net::NetError::Cancelled));
            }
            let url = "https://threatfox-api.abuse.ch/api/v1/";
            let body = json!({ "query": "search_ioc", "search_term": value }).to_string();
            responses.push((
                "ThreatFox",
                post(
                    net,
                    url,
                    ("application/json", body.clone().into_bytes()),
                    format!("POST {url} {body}"),
                    "ThreatFox",
                    auth_key,
                    cancel,
                )
                .await,
            ));
        }
        Indicator::Hash { .. } => {
            let url = "https://mb-api.abuse.ch/api/v1/";
            responses.push((
                "MalwareBazaar",
                post(
                    net,
                    url,
                    (
                        "application/x-www-form-urlencoded",
                        form(&[("query", "get_info"), ("hash", &value)]),
                    ),
                    format!("POST {url} query=get_info&hash={value}"),
                    "MalwareBazaar",
                    auth_key,
                    cancel,
                )
                .await,
            ));
            if cancel.is_cancelled() {
                return Err(SourceError::Net(ghost_net::NetError::Cancelled));
            }
            let url = "https://threatfox-api.abuse.ch/api/v1/";
            let body = json!({ "query": "search_hash", "hash": value }).to_string();
            responses.push((
                "ThreatFox",
                post(
                    net,
                    url,
                    ("application/json", body.clone().into_bytes()),
                    format!("POST {url} {body}"),
                    "ThreatFox",
                    auth_key,
                    cancel,
                )
                .await,
            ));
        }
    }
    if responses
        .iter()
        .any(|(_, r)| matches!(r, Err(e) if e.is_cancelled()))
    {
        return Err(SourceError::Net(ghost_net::NetError::Cancelled));
    }
    build_outcome(target, responses)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ghost_core::provenance::ObservationObject;

    use super::*;
    use crate::threat::{HASH_OF, MALWARE, VERDICT};

    fn ok(service: &'static str, body: Value) -> (&'static str, Fetch) {
        let artifact = ArtifactDraft {
            fetched_at: "2026-12-01T10:00:00Z".into(),
            request_summary: format!("POST {service}"),
            media_type: "application/json".into(),
            body: vec![],
        };
        (service, Ok((artifact, serde_json::to_vec(&body).unwrap())))
    }

    fn values(outcome: &SourceOutcome, predicate: Predicate) -> Vec<String> {
        outcome
            .observations
            .iter()
            .filter(|o| o.predicate == predicate)
            .map(|o| match &o.object {
                ObservationObject::Literal(v) => v.clone(),
                ObservationObject::Entity(e) => e.key(),
            })
            .collect()
    }

    #[test]
    fn urlhaus_and_threatfox_for_a_domain() {
        let target = EntityRef::domain("bad.example").unwrap();
        let urlhaus = json!({"query_status": "ok", "host": "bad.example", "url_count": "2",
        "firstseen": "2026-01-01 00:00:00 UTC",
        "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"},
        "urls": [
            {"url": "http://bad.example/a.exe", "url_status": "online", "threat": "malware_download",
             "date_added": "2026-11-01", "tags": ["exe", "Emotet"], "reporter": "someone"},
            {"url": "http://bad.example/b.exe", "url_status": "offline", "threat": "malware_download",
             "tags": null}
        ]});
        let threatfox = json!({"query_status": "ok", "data": [
            {"id": "1", "ioc": "bad.example", "ioc_type": "domain", "threat_type": "botnet_cc",
             "threat_type_desc": "Botnet C&C", "malware_printable": "Cobalt Strike",
             "confidence_level": 100, "first_seen": "2026-10-01", "tags": ["c2"], "reporter": "x"},
            {"id": "2", "ioc": "notbad.example", "ioc_type": "domain", "threat_type": "botnet_cc",
             "malware_printable": "Other", "confidence_level": 100}
        ]});
        let outcome = build_outcome(
            &target,
            vec![ok("URLhaus", urlhaus), ok("ThreatFox", threatfox)],
        )
        .unwrap();
        assert_eq!(values(&outcome, URLHAUS_URLS), ["2"]);
        assert_eq!(values(&outcome, URLHAUS_URL).len(), 2);
        assert_eq!(values(&outcome, URLHAUS_BLOCKLIST), ["spamhaus_dbl"]);
        assert_eq!(values(&outcome, THREATFOX_IOC), ["Botnet C&C"]);
        assert_eq!(values(&outcome, MALWARE), ["malware:cobaltstrike"]);
        assert_eq!(values(&outcome, VERDICT), ["malicious"]);
        assert_eq!(outcome.artifacts.len(), 2);
        assert!(!format!("{:?}", outcome.observations).contains("someone"));
    }

    #[test]
    fn ip_port_iocs_match_the_ip_and_no_results_is_no_reports() {
        let target = EntityRef::ip("198.51.100.7").unwrap();
        let threatfox = json!({"query_status": "ok", "data": [
            {"ioc": "198.51.100.7:443", "ioc_type": "ip:port", "threat_type_desc": "Botnet C&C",
             "malware_printable": "Unknown malware", "confidence_level": 25},
            {"ioc": "198.51.100.70:443", "ioc_type": "ip:port", "confidence_level": 100}
        ]});
        let outcome = build_outcome(
            &target,
            vec![
                ok("URLhaus", json!({"query_status": "no_results"})),
                ok("ThreatFox", threatfox),
            ],
        )
        .unwrap();
        assert_eq!(values(&outcome, THREATFOX_IOC).len(), 1);
        assert!(values(&outcome, MALWARE).is_empty());
        assert_eq!(values(&outcome, VERDICT), ["suspicious"]);

        let outcome = build_outcome(
            &target,
            vec![
                ok("URLhaus", json!({"query_status": "no_results"})),
                ok("ThreatFox", json!({"query_status": "no_result", "data": "Your search did not yield any results"})),
            ],
        )
        .unwrap();
        assert_eq!(values(&outcome, VERDICT), ["no_reports"]);
    }

    #[test]
    fn malwarebazaar_sample_links_hashes_and_family() {
        let target = EntityRef::file_hash("44d88612fea8a8f36de82e1278abb02f").unwrap();
        let bazaar = json!({"query_status": "ok", "data": [{
            "sha256_hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "md5_hash": "44d88612fea8a8f36de82e1278abb02f", "file_name": "invoice.exe",
            "file_size": 1024, "file_type": "exe", "signature": "AgentTesla",
            "first_seen": "2026-01-01 00:00:00", "tags": ["AgentTesla", "exe"]}]});
        let outcome = build_outcome(
            &target,
            vec![
                ok("MalwareBazaar", bazaar),
                (
                    "ThreatFox",
                    Err(SourceError::Unsupported("ThreatFox respondió 404".into())),
                ),
            ],
        )
        .unwrap();
        assert_eq!(values(&outcome, BAZAAR_SAMPLE), ["exe"]);
        assert_eq!(values(&outcome, MALWARE), ["malware:agenttesla"]);
        assert_eq!(values(&outcome, HASH_OF).len(), 1);
        assert_eq!(values(&outcome, VERDICT), ["malicious"]);
        assert_eq!(outcome.warnings.len(), 1);
    }

    #[test]
    fn all_failed_or_unauthorized_is_an_error() {
        let target = EntityRef::ip("198.51.100.7").unwrap();
        let unauthorized = || Err(SourceError::Unsupported("401".into()));
        assert!(matches!(
            build_outcome(
                &target,
                vec![("URLhaus", unauthorized()), ("ThreatFox", unauthorized())]
            ),
            Err(SourceError::Unsupported(_))
        ));
        assert!(
            build_outcome(
                &target,
                vec![ok("URLhaus", json!({"query_status": "invalid_host"}))]
            )
            .is_err()
        );
    }
}
