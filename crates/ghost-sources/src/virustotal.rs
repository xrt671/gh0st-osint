//! VirusTotal (API v3): análisis de motores antivirus y reputación de una IP, un dominio o un
//! hash de archivo.
//!
//! - Solo consulta: nunca se sube un archivo ni una URL (eso los haría públicos en
//!   VirusTotal).
//! - Clave del usuario (cabecera `x-apikey`). El plan gratuito admite 4 peticiones por minuto
//!   y no permite uso comercial.
//! - 404 = VirusTotal no conoce el indicador.

use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{Credibility, Predicate, Reliability, SourceInfo, SourceOutcome};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::json;

use crate::SourceError;
use crate::threat::{
    self, Indicator, MAX_ITEMS, Observations, Response, Verdict, int, strings, text, unix_date,
};

pub const SOURCE: SourceInfo = SourceInfo {
    id: "virustotal",
    name: "VirusTotal",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "virustotal",
    url: "https://www.virustotal.com",
};

/// Detecciones del último análisis (`malicious/total`), con el desglose en calificadores.
pub const DETECTIONS: Predicate = Predicate::new("threat.vt.detections", None);
/// Reputación de la comunidad de VirusTotal (entero; negativo = mala).
pub const REPUTATION: Predicate = Predicate::new("threat.vt.reputation", None);
/// Etiqueta de amenaza sugerida (archivos).
pub const LABEL: Predicate = Predicate::new("threat.vt.label", None);
/// Tipo de archivo.
pub const FILE_TYPE: Predicate = Predicate::new("threat.vt.file_type", None);
/// Nombre más significativo con el que se ha enviado el archivo.
pub const FILE_NAME: Predicate = Predicate::new("threat.vt.file_name", None);
/// Primera vez que se envió el archivo.
pub const FIRST_SUBMISSION: Predicate = Predicate::new("threat.vt.first_submission", None);
/// Categoría asignada por un servicio de clasificación web (dominios).
pub const CATEGORY: Predicate = Predicate::new("threat.vt.category", None);

const METHOD: &str = "virustotal-api-v3";
/// Plan gratuito: 4 peticiones por minuto.
const MIN_INTERVAL: Duration = Duration::from_secs(15);
/// Como mucho tantos motores con detección en los calificadores.
const MAX_ENGINES: usize = 25;

fn endpoint(indicator: &Indicator) -> String {
    let base = "https://www.virustotal.com/api/v3";
    match indicator {
        Indicator::Ip(ip) => format!("{base}/ip_addresses/{ip}"),
        Indicator::Domain(domain) => format!("{base}/domains/{domain}"),
        Indicator::Hash { hex, .. } => format!("{base}/files/{hex}"),
    }
}

/// Veredicto a partir de las detecciones: 3 o más motores = malicioso; 1–2 o «sospechoso» =
/// sospechoso (los falsos positivos aislados son habituales).
fn verdict(malicious: i64, suspicious: i64) -> Verdict {
    if malicious >= 3 {
        Verdict::Malicious
    } else if malicious > 0 || suspicious > 0 {
        Verdict::Suspicious
    } else {
        Verdict::NoReports
    }
}

/// Convierte la respuesta en observaciones. `body = None` significa 404.
pub fn build_outcome(
    target: &EntityRef,
    body: Option<&[u8]>,
    artifact: ghost_core::provenance::ArtifactDraft,
) -> Result<SourceOutcome, SourceError> {
    let mut obs = Observations::new(target, &artifact.fetched_at, METHOD);
    let mut notes = Vec::new();
    let Some(body) = body else {
        obs.verdict(
            Verdict::NoReports,
            ghost_core::tr!(
                "VirusTotal no conoce el indicador",
                "VirusTotal does not know the indicator"
            ),
            0,
        );
        notes.push(ghost_core::tr!(
            "VirusTotal no tiene datos de este indicador.",
            "VirusTotal has no data for this indicator."
        ));
        return Ok(SourceOutcome {
            source: SOURCE,
            artifacts: vec![artifact],
            observations: obs.items,
            warnings: Vec::new(),
            notes,
        });
    };
    let json = threat::parse_json(body, "VirusTotal")?;
    let attributes = &json["data"]["attributes"];
    if !attributes.is_object() {
        return Err(SourceError::Parse(
            "VirusTotal: falta data.attributes".into(),
        ));
    }

    let stats = &attributes["last_analysis_stats"];
    if stats.is_object() {
        let n = |k: &str| int(&stats[k]).unwrap_or(0);
        let (malicious, suspicious) = (n("malicious"), n("suspicious"));
        let total = malicious + suspicious + n("harmless") + n("undetected");
        let engines: Vec<String> = attributes["last_analysis_results"]
            .as_object()
            .map(|results| {
                let mut flagged: Vec<(u8, String)> = results
                    .iter()
                    .filter_map(|(engine, r)| {
                        let rank = match r["category"].as_str()? {
                            "malicious" => 0,
                            "suspicious" => 1,
                            _ => return None,
                        };
                        let name = text(&r["engine_name"]).unwrap_or_else(|| engine.clone());
                        Some(match text(&r["result"]) {
                            Some(result) => (rank, format!("{name}: {result}")),
                            None => (rank, name),
                        })
                    })
                    .collect();
                flagged.sort();
                flagged
                    .into_iter()
                    .take(MAX_ENGINES)
                    .map(|(_, e)| e)
                    .collect()
            })
            .unwrap_or_default();
        let analyzed = unix_date(&attributes["last_analysis_date"]);
        obs.literal(
            DETECTIONS,
            format!("{malicious}/{total}"),
            json!({
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": n("harmless"),
                "undetected": n("undetected"),
                "analyzedAt": analyzed,
                "engines": engines,
            }),
            0,
        );
        let v = verdict(malicious, suspicious);
        let reason = if malicious + suspicious > 0 {
            format!("{malicious} motores lo detectan como malicioso y {suspicious} como sospechoso")
        } else {
            format!("ningún motor lo detecta ({total} analizados)")
        };
        obs.verdict(v, reason, 0);
    } else {
        obs.verdict(
            Verdict::NoReports,
            ghost_core::tr!("sin análisis de motores", "no engine analysis"),
            0,
        );
        notes.push(ghost_core::tr!(
            "VirusTotal conoce el indicador pero no tiene análisis de motores.",
            "VirusTotal knows the indicator but has no engine analysis."
        ));
    }

    if let Some(reputation) = int(&attributes["reputation"]) {
        let votes = &attributes["total_votes"];
        obs.literal(
            REPUTATION,
            reputation.to_string(),
            json!({
                "harmlessVotes": int(&votes["harmless"]),
                "maliciousVotes": int(&votes["malicious"]),
            }),
            0,
        );
    }

    let tags = strings(&attributes["tags"]);
    obs.tags(tags.iter().map(String::as_str), 0);

    // Archivos: identificación y clasificación.
    let classification = &attributes["popular_threat_classification"];
    if let Some(label) = text(&classification["suggested_threat_label"]) {
        obs.literal(LABEL, label, json!({}), 0);
    }
    // Familias sugeridas por las etiquetas de los motores: credibilidad «posible».
    if let Some(names) = classification["popular_threat_name"].as_array() {
        for name in names.iter().take(3) {
            if let Some(family) = text(&name["value"]) {
                obs.malware(&family, Credibility::POSSIBLE, 0);
            }
        }
    }
    if let Some(categories) = classification["popular_threat_category"].as_array() {
        let cats: Vec<String> = categories
            .iter()
            .filter_map(|c| text(&c["value"]))
            .collect();
        obs.tags(cats.iter().map(String::as_str), 0);
    }
    if let Some(kind) = text(&attributes["type_description"]) {
        obs.literal(
            FILE_TYPE,
            kind,
            json!({ "size": int(&attributes["size"]) }),
            0,
        );
    }
    if let Some(name) = text(&attributes["meaningful_name"]) {
        obs.literal(FILE_NAME, name, json!({}), 0);
    }
    if let Some(date) = unix_date(&attributes["first_submission_date"]) {
        obs.literal(FIRST_SUBMISSION, date, json!({}), 0);
    }
    if let Some(sha256) = attributes["sha256"].as_str() {
        obs.hash_of(sha256, 0);
    }

    // Dominios: categorías de los servicios de clasificación web.
    if let Some(categories) = attributes["categories"].as_object() {
        let mut seen: Vec<String> = Vec::new();
        for (service, category) in categories {
            let Some(category) = text(category) else {
                continue;
            };
            let lower = category.to_lowercase();
            if seen.contains(&lower) || seen.len() >= MAX_ITEMS {
                continue;
            }
            seen.push(lower);
            obs.literal(CATEGORY, category, json!({ "service": service }), 0);
        }
    }

    Ok(SourceOutcome {
        source: SOURCE,
        artifacts: vec![artifact],
        observations: obs.items,
        warnings: Vec::new(),
        notes,
    })
}

pub async fn collect(
    net: &Net,
    target: &EntityRef,
    api_key: &str,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let indicator = Indicator::from_entity(target).ok_or_else(|| {
        SourceError::Unsupported(ghost_core::tr!(
            "VirusTotal no admite este tipo",
            "VirusTotal does not support this type"
        ))
    })?;
    let url = endpoint(&indicator);
    let headers = [("x-apikey", api_key)];
    let spec = RequestSpec {
        min_interval: MIN_INTERVAL,
        retries: 1,
        headers: &headers,
        max_bytes: 10 * 1024 * 1024,
        ..RequestSpec::get("virustotal", &url)
    };
    let response = threat::request(net, &spec, "VirusTotal", cancel).await?;
    // Sin la clave: solo la URL.
    let artifact = threat::artifact(format!("GET {url}"), &response);
    let body = match &response {
        Response::Found(fetched) => Some(fetched.body.as_slice()),
        Response::NotFound { .. } => None,
    };
    build_outcome(target, body, artifact)
}

/// Solo para pruebas: un análisis con `malicious` detecciones.
#[cfg(test)]
fn sample(malicious: i64) -> serde_json::Value {
    json!({"data": {"id": "x", "type": "file", "attributes": {
        "last_analysis_date": 1_700_000_000,
        "last_analysis_stats": {"malicious": malicious, "suspicious": 0, "harmless": 0,
                                "undetected": 60, "timeout": 1},
        "last_analysis_results": {
            "EngineA": {"category": "malicious", "engine_name": "EngineA", "result": "EICAR-Test-File"},
            "EngineB": {"category": "undetected", "engine_name": "EngineB", "result": null}
        },
        "reputation": -12,
        "total_votes": {"harmless": 0, "malicious": 4},
        "tags": ["text", "attachment"],
        "type_description": "Text",
        "size": 68,
        "meaningful_name": "eicar.com",
        "first_submission_date": 1_148_301_722,
        "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "popular_threat_classification": {
            "suggested_threat_label": "virus.eicar/test",
            "popular_threat_name": [{"count": 40, "value": "eicar"}],
            "popular_threat_category": [{"count": 30, "value": "virus"}]
        }
    }}})
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ghost_core::provenance::{ArtifactDraft, ObservationObject};

    use super::*;
    use crate::threat::{HASH_OF, MALWARE, VERDICT};

    fn artifact() -> ArtifactDraft {
        ArtifactDraft {
            fetched_at: "2026-12-01T10:00:00Z".into(),
            request_summary: "GET x".into(),
            media_type: "application/json".into(),
            body: vec![],
        }
    }

    fn literal(outcome: &SourceOutcome, predicate: Predicate) -> Option<String> {
        outcome
            .observations
            .iter()
            .find(|o| o.predicate == predicate)
            .map(|o| match &o.object {
                ObservationObject::Literal(v) => v.clone(),
                ObservationObject::Entity(e) => e.key(),
            })
    }

    #[test]
    fn parses_a_file_report() {
        let target = EntityRef::file_hash("44d88612fea8a8f36de82e1278abb02f").unwrap();
        let body = serde_json::to_vec(&sample(57)).unwrap();
        let outcome = build_outcome(&target, Some(&body), artifact()).unwrap();
        assert_eq!(literal(&outcome, DETECTIONS).as_deref(), Some("57/117"));
        assert_eq!(literal(&outcome, VERDICT).as_deref(), Some("malicious"));
        assert_eq!(literal(&outcome, REPUTATION).as_deref(), Some("-12"));
        assert_eq!(literal(&outcome, MALWARE).as_deref(), Some("malware:eicar"));
        assert_eq!(literal(&outcome, FILE_NAME).as_deref(), Some("eicar.com"));
        assert_eq!(
            literal(&outcome, HASH_OF).as_deref(),
            Some("document:275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
        );
        let detections = outcome
            .observations
            .iter()
            .find(|o| o.predicate == DETECTIONS)
            .unwrap();
        assert_eq!(
            detections.qualifiers["engines"],
            json!(["EngineA: EICAR-Test-File"])
        );
    }

    #[test]
    fn few_detections_are_only_suspicious_and_404_is_no_reports() {
        let target = EntityRef::ip("203.0.113.9").unwrap();
        let body = serde_json::to_vec(&sample(1)).unwrap();
        let outcome = build_outcome(&target, Some(&body), artifact()).unwrap();
        assert_eq!(literal(&outcome, VERDICT).as_deref(), Some("suspicious"));
        // Una IP no produce relación con un archivo aunque la respuesta traiga un SHA-256.
        assert_eq!(literal(&outcome, HASH_OF), None);

        let outcome = build_outcome(&target, None, artifact()).unwrap();
        assert_eq!(literal(&outcome, VERDICT).as_deref(), Some("no_reports"));
        assert_eq!(outcome.notes.len(), 1);
    }

    #[test]
    fn rejects_unexpected_json() {
        let target = EntityRef::ip("203.0.113.9").unwrap();
        assert!(build_outcome(&target, Some(b"{}"), artifact()).is_err());
        assert!(build_outcome(&target, Some(b"<html>"), artifact()).is_err());
    }
}
