//! Shodan InternetDB: puertos abiertos, etiquetas, CPE y vulnerabilidades conocidas de una IP
//! según los escaneos de Shodan.
//!
//! - Gratuita y sin clave; uso no comercial. Datos actualizados semanalmente.
//! - Las vulnerabilidades las **deduce Shodan por la versión** del software (no las comprueba):
//!   credibilidad «posible».
//! - 404 = Shodan no tiene datos de la IP.
//! - No contacta con la IP: es la base de datos de Shodan.

use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationObject, Predicate, Reliability, SourceInfo,
    SourceOutcome,
};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::json;

use crate::SourceError;
use crate::threat::{self, Indicator, MAX_ITEMS, Observations, Response, Verdict, strings};

pub const SOURCE: SourceInfo = SourceInfo {
    id: "internetdb",
    name: "Shodan InternetDB",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "shodan",
    url: "https://internetdb.shodan.io",
};

pub const PORT: Predicate = Predicate::new("threat.shodan.port", None);
pub const SHODAN_TAG: Predicate = Predicate::new("threat.shodan.tag", None);
pub const CPE: Predicate = Predicate::new("threat.shodan.cpe", None);
/// CVE deducido por la versión del software (sin verificar).
pub const VULN: Predicate = Predicate::new("threat.shodan.vuln", None);
/// Nombre de host asociado a la IP en Shodan (texto).
pub const HOSTNAME: Predicate = Predicate::new("threat.shodan.hostname", None);

const METHOD: &str = "shodan-internetdb";
const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// Etiquetas de Shodan que indican compromiso o actividad maliciosa.
const BAD_TAGS: [&str; 4] = ["compromised", "c2", "malware", "doublepulsar"];
const MAX_VULNS: usize = 50;
const MAX_PORTS: usize = 100;

pub fn build_outcome(
    target: &EntityRef,
    body: Option<&[u8]>,
    artifact: ArtifactDraft,
) -> Result<SourceOutcome, SourceError> {
    let mut obs = Observations::new(target, &artifact.fetched_at, METHOD);
    let mut notes = Vec::new();
    let Some(body) = body else {
        notes.push(ghost_core::tr!(
            "Shodan no tiene datos de esta IP.",
            "Shodan has no data for this IP."
        ));
        return Ok(SourceOutcome {
            source: SOURCE,
            artifacts: vec![artifact],
            observations: obs.items,
            warnings: Vec::new(),
            notes,
        });
    };
    let json = threat::parse_json(body, "InternetDB")?;
    let Some(ports) = json["ports"].as_array() else {
        return Err(SourceError::Parse("InternetDB: falta ports".into()));
    };
    let mut ports: Vec<i64> = ports.iter().filter_map(serde_json::Value::as_i64).collect();
    ports.sort_unstable();
    for port in ports.iter().take(MAX_PORTS) {
        obs.literal(PORT, port.to_string(), json!({}), 0);
    }
    let tags = strings(&json["tags"]);
    for tag in tags.iter().take(MAX_ITEMS) {
        obs.literal(SHODAN_TAG, tag.clone(), json!({}), 0);
    }
    for cpe in strings(&json["cpes"]).into_iter().take(MAX_ITEMS) {
        obs.literal(CPE, cpe, json!({}), 0);
    }
    let vulns = strings(&json["vulns"]);
    for vuln in vulns.iter().take(MAX_VULNS) {
        obs.push_on(
            target.clone(),
            VULN,
            ObservationObject::Literal(vuln.clone()),
            Credibility::POSSIBLE,
            json!({ "inferred": true }),
            0,
        );
    }
    if vulns.len() > MAX_VULNS {
        notes.push(ghost_core::tr!(
            "Shodan asocia {} vulnerabilidades; se guardan las {MAX_VULNS} primeras.",
            "Shodan lists {} vulnerabilities; the first {MAX_VULNS} are kept.",
            vulns.len()
        ));
    }
    for hostname in strings(&json["hostnames"]).into_iter().take(MAX_ITEMS) {
        obs.literal(HOSTNAME, hostname, json!({}), 0);
    }
    let bad: Vec<&str> = tags
        .iter()
        .map(String::as_str)
        .filter(|t| BAD_TAGS.contains(&t.to_lowercase().as_str()))
        .collect();
    if !bad.is_empty() {
        obs.verdict(
            Verdict::Suspicious,
            format!("Shodan la etiqueta como {}", bad.join(", ")),
            0,
        );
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
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let Some(Indicator::Ip(ip)) = Indicator::from_entity(target) else {
        return Err(SourceError::Unsupported(ghost_core::tr!(
            "InternetDB solo admite direcciones IP",
            "InternetDB only supports IP addresses"
        )));
    };
    let url = format!("https://internetdb.shodan.io/{ip}");
    let spec = RequestSpec {
        min_interval: MIN_INTERVAL,
        ..RequestSpec::get("internetdb", &url)
    };
    let response = threat::request(net, &spec, "InternetDB", cancel).await?;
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
    use crate::threat::VERDICT;

    fn artifact() -> ArtifactDraft {
        ArtifactDraft {
            fetched_at: "2026-12-01T10:00:00Z".into(),
            request_summary: "GET x".into(),
            media_type: "application/json".into(),
            body: vec![],
        }
    }

    #[test]
    fn ports_vulns_and_bad_tags() {
        let target = EntityRef::ip("198.51.100.7").unwrap();
        let body = json!({"ip": "198.51.100.7", "ports": [443, 22], "tags": ["c2", "cloud"],
            "cpes": ["cpe:/a:openbsd:openssh:8.2"], "vulns": ["CVE-2023-38408"],
            "hostnames": ["h.example.net"]});
        let outcome = build_outcome(
            &target,
            Some(&serde_json::to_vec(&body).unwrap()),
            artifact(),
        )
        .unwrap();
        let ports: Vec<_> = outcome
            .observations
            .iter()
            .filter(|o| o.predicate == PORT)
            .map(|o| o.object.clone())
            .collect();
        assert_eq!(
            ports,
            [
                ObservationObject::Literal("22".into()),
                ObservationObject::Literal("443".into())
            ]
        );
        let vuln = outcome
            .observations
            .iter()
            .find(|o| o.predicate == VULN)
            .unwrap();
        assert_eq!(vuln.credibility, Credibility::POSSIBLE);
        assert!(outcome.observations.iter().any(|o| o.predicate == VERDICT));
    }

    #[test]
    fn not_found_is_a_note_without_verdict() {
        let target = EntityRef::ip("198.51.100.7").unwrap();
        let outcome = build_outcome(&target, None, artifact()).unwrap();
        assert!(outcome.observations.is_empty());
        assert_eq!(outcome.notes.len(), 1);
        let clean = json!({"ports": [80], "tags": [], "cpes": [], "vulns": [], "hostnames": []});
        let outcome = build_outcome(
            &target,
            Some(&serde_json::to_vec(&clean).unwrap()),
            artifact(),
        )
        .unwrap();
        assert!(!outcome.observations.iter().any(|o| o.predicate == VERDICT));
        assert!(build_outcome(&target, Some(b"{}"), artifact()).is_err());
    }
}
