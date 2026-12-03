//! AbuseIPDB (API v2, `check`): informes de abuso de una IP enviados por la comunidad.
//!
//! - Clave del usuario (cabecera `Key`). El plan gratuito admite 1000 consultas al día.
//! - Sin `verbose`: no se piden los informes individuales (llevan comentarios libres y nombres
//!   de quienes informan). Solo la puntuación y los recuentos.
//! - No se guardan el ISP, el dominio ni los nombres de host: los aporta IP Intelligence con
//!   fuentes de autoridad.

use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{ArtifactDraft, Predicate, Reliability, SourceInfo, SourceOutcome};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::json;

use crate::SourceError;
use crate::threat::{self, Indicator, Observations, Response, Verdict, int, text};

pub const SOURCE: SourceInfo = SourceInfo {
    id: "abuseipdb",
    name: "AbuseIPDB",
    class: SourceClass::ThirdPartyPassive,
    // Informes de la comunidad, sin verificación individual.
    reliability: Reliability::C,
    independence_group: "abuseipdb",
    url: "https://www.abuseipdb.com",
};

/// Puntuación de confianza de abuso (0–100), con los recuentos en calificadores.
pub const SCORE: Predicate = Predicate::new("threat.abuseipdb.score", None);
/// Tipo de uso de la IP según AbuseIPDB (centro de datos, ISP residencial…).
pub const USAGE: Predicate = Predicate::new("threat.abuseipdb.usage", None);

const METHOD: &str = "abuseipdb-api-v2-check";
/// Días de informes que se tienen en cuenta.
const MAX_AGE_DAYS: u32 = 90;
const MIN_INTERVAL: Duration = Duration::from_secs(1);

fn verdict(score: i64, reports: i64, whitelisted: bool) -> (Verdict, String) {
    if whitelisted {
        return (
            Verdict::Benign,
            ghost_core::tr!(
                "en la lista blanca de AbuseIPDB",
                "on the AbuseIPDB allowlist"
            ),
        );
    }
    let reason = ghost_core::tr!(
        "puntuación {score}/100 con {reports} informes en {MAX_AGE_DAYS} días",
        "score {score}/100 with {reports} reports in {MAX_AGE_DAYS} days"
    );
    let verdict = if score >= 75 {
        Verdict::Malicious
    } else if score >= 25 {
        Verdict::Suspicious
    } else if reports > 0 {
        Verdict::Low
    } else {
        return (
            Verdict::NoReports,
            format!("sin informes en {MAX_AGE_DAYS} días"),
        );
    };
    (verdict, reason)
}

pub fn build_outcome(
    target: &EntityRef,
    body: &[u8],
    artifact: ArtifactDraft,
) -> Result<SourceOutcome, SourceError> {
    let json = threat::parse_json(body, "AbuseIPDB")?;
    let data = &json["data"];
    let score = int(&data["abuseConfidenceScore"])
        .ok_or_else(|| SourceError::Parse("AbuseIPDB: falta abuseConfidenceScore".into()))?;
    let reports = int(&data["totalReports"]).unwrap_or(0);
    let whitelisted = data["isWhitelisted"].as_bool().unwrap_or(false);

    let mut obs = Observations::new(target, &artifact.fetched_at, METHOD);
    obs.literal(
        SCORE,
        score.to_string(),
        json!({
            "reports": reports,
            "distinctUsers": int(&data["numDistinctUsers"]),
            "lastReportedAt": text(&data["lastReportedAt"]),
            "whitelisted": data["isWhitelisted"].as_bool(),
            "tor": data["isTor"].as_bool(),
            "maxAgeDays": MAX_AGE_DAYS,
        }),
        0,
    );
    if let Some(usage) = text(&data["usageType"]) {
        obs.literal(USAGE, usage, json!({}), 0);
    }
    let (verdict, reason) = verdict(score, reports, whitelisted);
    obs.verdict(verdict, reason, 0);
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
    api_key: &str,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let Some(Indicator::Ip(ip)) = Indicator::from_entity(target) else {
        return Err(SourceError::Unsupported(ghost_core::tr!(
            "AbuseIPDB solo admite direcciones IP",
            "AbuseIPDB only supports IP addresses"
        )));
    };
    let url = format!(
        "https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays={MAX_AGE_DAYS}"
    );
    let headers = [("Key", api_key)];
    let spec = RequestSpec {
        min_interval: MIN_INTERVAL,
        retries: 1,
        headers: &headers,
        ..RequestSpec::get("abuseipdb", &url)
    };
    let response = threat::request(net, &spec, "AbuseIPDB", cancel).await?;
    let artifact = threat::artifact(format!("GET {url}"), &response);
    match &response {
        Response::Found(fetched) => build_outcome(target, &fetched.body, artifact),
        Response::NotFound { .. } => Err(SourceError::Parse(
            "AbuseIPDB respondió 404 a una consulta válida".into(),
        )),
    }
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

    fn verdict_of(body: serde_json::Value) -> String {
        let target = EntityRef::ip("203.0.113.9").unwrap();
        let outcome =
            build_outcome(&target, &serde_json::to_vec(&body).unwrap(), artifact()).unwrap();
        let o = outcome
            .observations
            .iter()
            .find(|o| o.predicate == VERDICT)
            .unwrap();
        match &o.object {
            ghost_core::provenance::ObservationObject::Literal(v) => v.clone(),
            ghost_core::provenance::ObservationObject::Entity(_) => unreachable!(),
        }
    }

    #[test]
    fn verdict_follows_score_reports_and_whitelist() {
        let data = |score: i64, reports: i64, white: bool| {
            json!({"data": {"ipAddress": "203.0.113.9", "abuseConfidenceScore": score,
                "totalReports": reports, "numDistinctUsers": 3, "isWhitelisted": white,
                "usageType": "Data Center/Web Hosting/Transit", "isp": "X", "isTor": false,
                "lastReportedAt": "2026-11-30T10:00:00+00:00"}})
        };
        assert_eq!(verdict_of(data(100, 900, false)), "malicious");
        assert_eq!(verdict_of(data(40, 10, false)), "suspicious");
        assert_eq!(verdict_of(data(3, 1, false)), "low");
        assert_eq!(verdict_of(data(0, 0, false)), "no_reports");
        assert_eq!(verdict_of(data(0, 0, true)), "benign");
    }

    #[test]
    fn keeps_counts_but_not_isp_or_reports() {
        let target = EntityRef::ip("203.0.113.9").unwrap();
        let body = json!({"data": {"abuseConfidenceScore": 10, "totalReports": 2,
            "isp": "Example ISP", "domain": "example.net", "hostnames": ["h.example.net"]}});
        let outcome =
            build_outcome(&target, &serde_json::to_vec(&body).unwrap(), artifact()).unwrap();
        let text = format!("{:?}", outcome.observations);
        assert!(!text.contains("Example ISP"));
        assert!(!text.contains("h.example.net"));
        assert!(build_outcome(&target, b"{\"errors\":[]}", artifact()).is_err());
    }
}
