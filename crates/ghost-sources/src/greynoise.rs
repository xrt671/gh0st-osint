//! GreyNoise Community: si una IP escanea Internet de forma masiva (ruido de fondo) o pertenece
//! a un servicio empresarial conocido (RIOT), y su clasificación.
//!
//! - API comunitaria sin clave, con cupo reducido; solo IPv4.
//! - 404 = GreyNoise no ha visto la IP escaneando.

use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{ArtifactDraft, Predicate, Reliability, SourceInfo, SourceOutcome};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::json;

use crate::SourceError;
use crate::threat::{self, Indicator, Observations, Response, Verdict, text};

pub const SOURCE: SourceInfo = SourceInfo {
    id: "greynoise",
    name: "GreyNoise Community",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "greynoise",
    url: "https://www.greynoise.io",
};

/// Clasificación (`malicious`, `benign`, `unknown`), con RIOT, nombre y fecha.
pub const CLASSIFICATION: Predicate = Predicate::new("threat.greynoise.classification", None);
/// `true`/`false`: GreyNoise la ha visto escaneando Internet.
pub const NOISE: Predicate = Predicate::new("threat.greynoise.noise", None);
/// Servicio empresarial conocido (RIOT), p. ej. «Google Public DNS».
pub const SERVICE: Predicate = Predicate::new("threat.greynoise.service", None);

const METHOD: &str = "greynoise-community-v3";
const MIN_INTERVAL: Duration = Duration::from_secs(2);

fn with_name(text: &str, name: Option<&str>) -> String {
    match name {
        Some(name) => format!("{text} ({name})"),
        None => text.to_owned(),
    }
}

pub fn build_outcome(
    target: &EntityRef,
    body: Option<&[u8]>,
    artifact: ArtifactDraft,
) -> Result<SourceOutcome, SourceError> {
    let mut obs = Observations::new(target, &artifact.fetched_at, METHOD);
    let Some(body) = body else {
        obs.literal(NOISE, "false", json!({}), 0);
        obs.verdict(
            Verdict::NoReports,
            ghost_core::tr!(
                "GreyNoise no la ha visto escaneando",
                "GreyNoise has not seen it scanning"
            ),
            0,
        );
        return Ok(outcome(obs, artifact));
    };
    let json = threat::parse_json(body, "GreyNoise")?;
    if !json.is_object() || json.get("noise").is_none() {
        return Err(SourceError::Parse("GreyNoise: falta noise".into()));
    }
    let noise = json["noise"].as_bool().unwrap_or(false);
    let riot = json["riot"].as_bool().unwrap_or(false);
    let classification = text(&json["classification"]);
    let name = text(&json["name"]).filter(|n| n != "unknown");
    obs.literal(NOISE, noise.to_string(), json!({}), 0);
    if let Some(classification) = &classification {
        obs.literal(
            CLASSIFICATION,
            classification.clone(),
            json!({ "riot": riot, "name": name, "lastSeen": text(&json["last_seen"]) }),
            0,
        );
    }
    if riot && let Some(name) = &name {
        obs.literal(SERVICE, name.clone(), json!({}), 0);
    }
    let (verdict, reason) = match (classification.as_deref(), noise, riot) {
        (Some("malicious"), ..) => (
            Verdict::Malicious,
            "GreyNoise la clasifica como maliciosa".to_owned(),
        ),
        (_, _, true) => (
            Verdict::Benign,
            with_name("servicio empresarial conocido", name.as_deref()),
        ),
        (Some("benign"), ..) => (
            Verdict::Benign,
            with_name("escáner legítimo", name.as_deref()),
        ),
        (_, true, _) => (
            Verdict::Low,
            "escanea Internet con un propósito desconocido".to_owned(),
        ),
        _ => (
            Verdict::NoReports,
            ghost_core::tr!(
                "GreyNoise no la ha visto escaneando",
                "GreyNoise has not seen it scanning"
            )
            .to_owned(),
        ),
    };
    obs.verdict(verdict, reason, 0);
    Ok(outcome(obs, artifact))
}

fn outcome(obs: Observations, artifact: ArtifactDraft) -> SourceOutcome {
    SourceOutcome {
        source: SOURCE,
        artifacts: vec![artifact],
        observations: obs.items,
        warnings: Vec::new(),
        notes: Vec::new(),
    }
}

pub async fn collect(
    net: &Net,
    target: &EntityRef,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let ip = match Indicator::from_entity(target) {
        Some(Indicator::Ip(ip)) if ip.is_ipv4() => ip,
        Some(Indicator::Ip(_)) => {
            return Err(SourceError::Unsupported(ghost_core::tr!(
                "GreyNoise Community solo admite IPv4",
                "GreyNoise Community only supports IPv4"
            )));
        }
        _ => {
            return Err(SourceError::Unsupported(ghost_core::tr!(
                "GreyNoise solo admite direcciones IP",
                "GreyNoise only supports IP addresses"
            )));
        }
    };
    let url = format!("https://api.greynoise.io/v3/community/{ip}");
    let spec = RequestSpec {
        min_interval: MIN_INTERVAL,
        retries: 1,
        ..RequestSpec::get("greynoise", &url)
    };
    let response = threat::request(net, &spec, "GreyNoise", cancel).await?;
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

    use ghost_core::provenance::ObservationObject;

    use super::*;
    use crate::threat::VERDICT;

    fn verdict(body: Option<serde_json::Value>) -> String {
        let target = EntityRef::ip("198.51.100.7").unwrap();
        let artifact = ArtifactDraft {
            fetched_at: "2026-12-01T10:00:00Z".into(),
            request_summary: "GET x".into(),
            media_type: "application/json".into(),
            body: vec![],
        };
        let body = body.map(|b| serde_json::to_vec(&b).unwrap());
        let outcome = build_outcome(&target, body.as_deref(), artifact).unwrap();
        outcome
            .observations
            .iter()
            .find(|o| o.predicate == VERDICT)
            .map(|o| match &o.object {
                ObservationObject::Literal(v) => v.clone(),
                ObservationObject::Entity(_) => unreachable!(),
            })
            .unwrap()
    }

    #[test]
    fn classification_to_verdict() {
        assert_eq!(verdict(None), "no_reports");
        assert_eq!(
            verdict(Some(
                json!({"noise": true, "riot": false, "classification": "malicious"})
            )),
            "malicious"
        );
        assert_eq!(
            verdict(Some(
                json!({"noise": false, "riot": true, "classification": "benign",
                                "name": "Google Public DNS"})
            )),
            "benign"
        );
        assert_eq!(
            verdict(Some(
                json!({"noise": true, "riot": false, "classification": "unknown"})
            )),
            "low"
        );
    }
}
