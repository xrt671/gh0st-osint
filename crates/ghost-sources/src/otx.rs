//! AlienVault OTX (LevelBlue Open Threat Exchange): pulsos de la comunidad que incluyen el
//! indicador y la validación de OTX (listas blancas, falsos positivos conocidos).
//!
//! - Sección `general` del indicador; sin clave (cupo público).
//! - Los pulsos los crea cualquier usuario y son muy ruidosos (campañas mezcladas, familias de
//!   malware mal etiquetadas) y sus textos a veces nombran o acusan a personas: fiabilidad C,
//!   credibilidad «posible» y **minimización**: de cada pulso solo se guardan su identificador,
//!   fechas, TLP y técnicas ATT&CK. Nombres, descripciones, etiquetas, familias, adversarios,
//!   autores y referencias no se extraen (siguen en la respuesta original, el artefacto).

use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::entity::is_subdomain;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationObject, Predicate, Reliability, SourceInfo,
    SourceOutcome,
};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::{Value, json};

use crate::threat::{self, Indicator, Observations, Response, Verdict, int, text};
use crate::{SourceError, excerpt};

pub const SOURCE: SourceInfo = SourceInfo {
    id: "otx",
    name: "AlienVault OTX",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::C,
    independence_group: "otx",
    url: "https://otx.alienvault.com",
};

/// Número de pulsos que incluyen el indicador.
pub const PULSES: Predicate = Predicate::new("threat.otx.pulses", None);
/// Un pulso (identificador de OTX), con fechas, técnicas ATT&CK y TLP.
pub const PULSE: Predicate = Predicate::new("threat.otx.pulse", None);
/// Validación de OTX (lista blanca, ranking de popularidad, falso positivo conocido).
pub const VALIDATION: Predicate = Predicate::new("threat.otx.validation", None);

const METHOD: &str = "otx-api-v1-indicators-general";
const MIN_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PULSES: usize = 10;
const MAX_LIST: usize = 10;

fn endpoint(indicator: &Indicator) -> String {
    let base = "https://otx.alienvault.com/api/v1/indicators";
    match indicator {
        Indicator::Ip(ip) if ip.is_ipv4() => format!("{base}/IPv4/{ip}/general"),
        Indicator::Ip(ip) => format!("{base}/IPv6/{ip}/general"),
        // OTX distingue dominios registrables (`domain`) de nombres de host (`hostname`).
        Indicator::Domain(d) if is_subdomain(d) => format!("{base}/hostname/{d}/general"),
        Indicator::Domain(d) => format!("{base}/domain/{d}/general"),
        Indicator::Hash { hex, .. } => format!("{base}/file/{hex}/general"),
    }
}

/// Técnicas MITRE ATT&CK de un pulso (solo identificadores con forma `T1234` o `T1234.001`).
fn attack_ids(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|ids| {
            ids.iter()
                .filter_map(|i| text(&i["id"]))
                .filter(|id| {
                    let (main, sub) = id.split_once('.').unwrap_or((id, "000"));
                    main.len() == 5
                        && main.starts_with('T')
                        && main[1..].bytes().all(|b| b.is_ascii_digit())
                        && sub.len() == 3
                        && sub.bytes().all(|b| b.is_ascii_digit())
                })
                .take(MAX_LIST)
                .collect()
        })
        .unwrap_or_default()
}

pub fn build_outcome(
    target: &EntityRef,
    body: Option<&[u8]>,
    artifact: ArtifactDraft,
) -> Result<SourceOutcome, SourceError> {
    let mut obs = Observations::new(target, &artifact.fetched_at, METHOD);
    let possible = |obs: &mut Observations, predicate, value: String, qualifiers| {
        obs.push_on(
            target.clone(),
            predicate,
            ObservationObject::Literal(value),
            Credibility::POSSIBLE,
            qualifiers,
            0,
        );
    };
    let Some(body) = body else {
        obs.verdict(
            Verdict::NoReports,
            ghost_core::tr!(
                "OTX no conoce el indicador",
                "OTX does not know the indicator"
            ),
            0,
        );
        return Ok(SourceOutcome {
            source: SOURCE,
            artifacts: vec![artifact],
            observations: obs.items,
            warnings: Vec::new(),
            notes: Vec::new(),
        });
    };
    let json = threat::parse_json(body, "OTX")?;
    let info = &json["pulse_info"];
    if !info.is_object() {
        return Err(SourceError::Parse("OTX: falta pulse_info".into()));
    }
    let count = int(&info["count"]).unwrap_or(0);
    obs.literal(PULSES, count.to_string(), json!({}), 0);

    let mut pulses: Vec<&Value> = info["pulses"]
        .as_array()
        .map(|p| p.iter().collect())
        .unwrap_or_default();
    pulses.sort_by(|a, b| b["modified"].as_str().cmp(&a["modified"].as_str()));
    for pulse in pulses.into_iter().take(MAX_PULSES) {
        let Some(id) = text(&pulse["id"]).filter(|id| id.bytes().all(|b| b.is_ascii_hexdigit()))
        else {
            continue;
        };
        possible(
            &mut obs,
            PULSE,
            id,
            json!({
                "created": text(&pulse["created"]),
                "modified": text(&pulse["modified"]),
                "attackIds": attack_ids(&pulse["attack_ids"]),
                "tlp": text(&pulse["TLP"]),
            }),
        );
    }

    let mut whitelisted = Vec::new();
    if let Some(validation) = json["validation"].as_array() {
        for v in validation.iter().take(MAX_LIST) {
            let Some(message) = text(&v["message"]).or_else(|| text(&v["name"])) else {
                continue;
            };
            let source = text(&v["source"]);
            if matches!(
                source.as_deref(),
                Some("whitelist" | "false_positive" | "majestic" | "akamai")
            ) {
                whitelisted.push(message.clone());
            }
            obs.literal(
                VALIDATION,
                excerpt(&message, 200),
                json!({ "source": source }),
                0,
            );
        }
    }

    let (verdict, reason) = if !whitelisted.is_empty() {
        (
            Verdict::Benign,
            format!("OTX lo valida como legítimo: {}", whitelisted.join("; ")),
        )
    } else if count >= 3 {
        (
            Verdict::Suspicious,
            format!("aparece en {count} pulsos de la comunidad"),
        )
    } else if count > 0 {
        (
            Verdict::Low,
            format!("aparece en {count} pulsos de la comunidad"),
        )
    } else {
        (
            Verdict::NoReports,
            ghost_core::tr!("en ningún pulso", "in no pulse"),
        )
    };
    obs.verdict(verdict, reason, 0);
    // Los veredictos de OTX tienen la credibilidad de los pulsos.
    for o in &mut obs.items {
        o.credibility = Credibility::POSSIBLE;
    }
    Ok(SourceOutcome {
        source: SOURCE,
        artifacts: vec![artifact],
        observations: obs.items,
        warnings: Vec::new(),
        notes: Vec::new(),
    })
}

pub async fn collect(
    net: &Net,
    target: &EntityRef,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let indicator = Indicator::from_entity(target).ok_or_else(|| {
        SourceError::Unsupported(ghost_core::tr!(
            "OTX no admite este tipo",
            "OTX does not support this type"
        ))
    })?;
    let url = endpoint(&indicator);
    let spec = RequestSpec {
        min_interval: MIN_INTERVAL,
        timeout: Duration::from_secs(45),
        max_bytes: 10 * 1024 * 1024,
        ..RequestSpec::get("otx", &url)
    };
    let response = threat::request(net, &spec, "OTX", cancel).await?;
    let artifact = threat::artifact(format!("GET {url}"), &response);
    let body = match &response {
        Response::Found(fetched) => Some(fetched.body.as_slice()),
        Response::NotFound { .. } => None,
    };
    build_outcome(target, body, artifact)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::threat::{MALWARE, VERDICT};

    fn artifact() -> ArtifactDraft {
        ArtifactDraft {
            fetched_at: "2026-12-01T10:00:00Z".into(),
            request_summary: "GET x".into(),
            media_type: "application/json".into(),
            body: vec![],
        }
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

    fn pulse(id: &str, modified: &str) -> Value {
        json!({"id": id, "name": "Somebody is responsible for X", "modified": modified, "created": modified,
               "tags": ["a"], "adversary": "", "TLP": "white",
               "malware_families": [{"id": "x", "display_name": "Some Person", "target": null}],
               "attack_ids": [{"id": "T1056", "name": "Input Capture"}],
               "author": {"username": "someone"}, "description": "d", "references": ["r"]})
    }

    #[test]
    fn pulses_are_possible_and_never_create_malware_entities() {
        let target = EntityRef::ip("198.51.100.7").unwrap();
        let body = json!({"pulse_info": {"count": 4, "pulses": [
            pulse("0a", "2025-01-01"), pulse("0b", "2026-01-01"), pulse("<script>", "2026-02-01")]},
            "validation": []});
        let outcome = build_outcome(
            &target,
            Some(&serde_json::to_vec(&body).unwrap()),
            artifact(),
        )
        .unwrap();
        assert_eq!(values(&outcome, PULSES), ["4"]);
        assert_eq!(values(&outcome, PULSE), ["0b", "0a"]);
        let pulse = outcome
            .observations
            .iter()
            .find(|o| o.predicate == PULSE)
            .unwrap();
        assert_eq!(pulse.qualifiers["attackIds"], json!(["T1056"]));
        assert!(values(&outcome, MALWARE).is_empty());
        assert_eq!(values(&outcome, VERDICT), ["suspicious"]);
        assert!(
            outcome
                .observations
                .iter()
                .all(|o| o.credibility == Credibility::POSSIBLE)
        );
        let text = format!("{:?}", outcome.observations);
        assert!(!text.contains("someone"));
        assert!(!text.contains("Somebody"));
        assert!(!text.contains("Some Person"));
    }

    #[test]
    fn whitelist_validation_is_benign() {
        let target = EntityRef::domain("google.com").unwrap();
        let body = json!({"pulse_info": {"count": 1, "pulses": []}, "validation": [
            {"source": "majestic", "message": "Whitelisted domain google.com", "name": "Whitelisted domain"},
            {"source": "alexa", "message": "Alexa rank: #1", "name": "Listed on Alexa"}]});
        let outcome = build_outcome(
            &target,
            Some(&serde_json::to_vec(&body).unwrap()),
            artifact(),
        )
        .unwrap();
        assert_eq!(values(&outcome, VERDICT), ["benign"]);
        assert_eq!(values(&outcome, VALIDATION).len(), 2);
        assert!(build_outcome(&target, Some(b"{}"), artifact()).is_err());
    }

    #[test]
    fn endpoints_by_kind() {
        let sub = Indicator::Domain("www.example.com".into());
        assert!(endpoint(&sub).contains("/hostname/www.example.com/"));
        let ip6 = Indicator::Ip("2001:db8::1".parse().unwrap());
        assert!(endpoint(&ip6).contains("/IPv6/"));
    }
}
