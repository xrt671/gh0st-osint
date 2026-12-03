//! Registro vía WHOIS (alternativa cuando el TLD no ofrece RDAP).
//!
//! WHOIS es texto libre sin formato común: la extracción es heurística y su credibilidad es
//! menor que la de RDAP. Como RDAP, no recoge datos de contacto.

use ghost_core::EntityRef;
use ghost_core::entity::registrable_domain;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net};
use serde_json::json;

use crate::SourceError;

pub const SOURCE: SourceInfo = SourceInfo {
    id: "whois",
    name: "WHOIS (registro del dominio)",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::C,
    // Mismos datos de origen que RDAP: no se corroboran entre sí.
    independence_group: "registry",
    url: "https://www.rfc-editor.org/rfc/rfc3912",
};

const IANA_WHOIS: &str = "whois.iana.org";
const METHOD: &str = "whois-text-parse";

pub async fn collect(
    net: &Net,
    domain: &EntityRef,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let registrable = registrable_domain(domain.canonical()).ok_or_else(|| {
        SourceError::Unsupported(ghost_core::tr!(
            "sin dominio registrable",
            "no registrable domain"
        ))
    })?;
    let tld = registrable
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_owned();

    let referral = net.whois(IANA_WHOIS, &tld, cancel).await?;
    let server = referral_server(&referral.text).ok_or_else(|| {
        SourceError::Unsupported(ghost_core::tr!(
            "IANA no indica servidor WHOIS para .{tld}",
            "IANA lists no WHOIS server for .{tld}"
        ))
    })?;
    let response = net.whois(&server, &registrable, cancel).await?;

    let subject = EntityRef::domain(&registrable).map_err(|e| SourceError::Parse(e.to_string()))?;
    let mut outcome = parse(&subject, &response.text, &response.fetched_at);
    outcome.artifacts.push(ArtifactDraft {
        fetched_at: response.fetched_at,
        request_summary: format!("whois -h {server} {registrable}"),
        media_type: "text/plain".into(),
        body: response.raw,
    });
    Ok(outcome)
}

/// Servidor WHOIS del TLD según la respuesta de whois.iana.org.
pub fn referral_server(text: &str) -> Option<String> {
    fields(text)
        .find(|(key, _)| key == "refer" || key == "whois")
        .map(|(_, value)| value.to_lowercase())
        .filter(|v| !v.is_empty())
}

/// Pares `clave: valor` con la clave en minúsculas. Ignora comentarios (`%`, `#`, `>>>`).
fn fields(text: &str) -> impl Iterator<Item = (String, String)> + '_ {
    text.lines().filter_map(|line| {
        let line = line.trim();
        if line.starts_with('%') || line.starts_with('#') || line.starts_with(">>>") {
            return None;
        }
        let (key, value) = line.split_once(':')?;
        let value = value.trim();
        (!value.is_empty()).then(|| (key.trim().to_lowercase(), value.to_owned()))
    })
}

const REGISTRAR_KEYS: &[&str] = &["registrar", "sponsoring registrar", "registrar name"];
const CREATED_KEYS: &[&str] = &[
    "creation date",
    "created",
    "created on",
    "registered on",
    "registration time",
    "domain registration date",
];
const EXPIRES_KEYS: &[&str] = &[
    "registry expiry date",
    "registrar registration expiration date",
    "expiration date",
    "expiry date",
    "expires",
    "expires on",
    "paid-till",
];
const UPDATED_KEYS: &[&str] = &[
    "updated date",
    "last updated",
    "last modified",
    "changed",
    "modified",
];
const NS_KEYS: &[&str] = &["name server", "nserver", "nameserver", "nameservers"];
const STATUS_KEYS: &[&str] = &["domain status", "status", "state"];
const NOT_FOUND: &[&str] = &[
    "no match",
    "not found",
    "no data found",
    "no entries found",
    "status: free",
];

pub fn parse(subject: &EntityRef, text: &str, observed_at: &str) -> SourceOutcome {
    let mut outcome = SourceOutcome {
        source: SOURCE,
        artifacts: Vec::new(),
        observations: Vec::new(),
        warnings: Vec::new(),
        notes: Vec::new(),
    };
    let lower = text.to_lowercase();
    if NOT_FOUND.iter().any(|marker| lower.contains(marker)) {
        outcome
            .warnings
            .push("El servidor WHOIS no tiene registro de este dominio.".into());
        return outcome;
    }

    let mut push = |predicate, object| {
        outcome.observations.push(ObservationDraft {
            subject: subject.clone(),
            predicate,
            object,
            observed_at: observed_at.to_owned(),
            method: METHOD,
            credibility: Credibility::POSSIBLE,
            transformations: vec!["whois-key-value"],
            qualifiers: json!({}),
            artifact: Some(0),
        });
    };

    let mut seen_registrar = false;
    let mut seen = std::collections::HashSet::new();
    for (key, value) in fields(text) {
        let key = key.as_str();
        // Cada dato se registra una vez aunque el servidor lo repita.
        if !seen.insert((key.to_owned(), value.clone())) {
            continue;
        }
        if REGISTRAR_KEYS.contains(&key) && !seen_registrar {
            if let Ok(org) = EntityRef::organization(&value) {
                seen_registrar = true;
                push(
                    Predicate::REGISTRATION_REGISTRAR,
                    ObservationObject::Entity(org),
                );
            }
        } else if CREATED_KEYS.contains(&key) {
            push(
                Predicate::REGISTRATION_CREATED,
                ObservationObject::Literal(value),
            );
        } else if EXPIRES_KEYS.contains(&key) {
            push(
                Predicate::REGISTRATION_EXPIRES,
                ObservationObject::Literal(value),
            );
        } else if UPDATED_KEYS.contains(&key) {
            push(
                Predicate::REGISTRATION_UPDATED,
                ObservationObject::Literal(value),
            );
        } else if NS_KEYS.contains(&key) {
            // Algunos servidores añaden IPs tras el nombre: «ns1.example.net 192.0.2.1».
            let name = value.split_whitespace().next().unwrap_or_default();
            if let Ok(ns) = EntityRef::domain(name) {
                push(
                    Predicate::REGISTRATION_NAMESERVER,
                    ObservationObject::Entity(ns),
                );
            }
        } else if STATUS_KEYS.contains(&key) {
            // «clientTransferProhibited https://icann.org/epp#…» → solo el código.
            let status = value
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_owned();
            push(
                Predicate::REGISTRATION_STATUS,
                ObservationObject::Literal(status),
            );
        }
    }
    if outcome.observations.is_empty() {
        outcome
            .warnings
            .push("No se reconocieron campos de registro en la respuesta WHOIS.".into());
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Formato habitual de los registros gTLD (datos ficticios).
    const SAMPLE: &str = "\
   Domain Name: EXAMPLE.TEST
   Registrar: Example Registrar, Inc.
   Creation Date: 2001-02-03T04:05:06Z
   Registry Expiry Date: 2030-02-03T04:05:06Z
   Updated Date: 2026-01-01T00:00:00Z
   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
   Name Server: NS1.EXAMPLE.NET
   Name Server: ns2.example.net 192.0.2.53
   Registrant Email: persona@example.org
>>> Last update of whois database: 2026-12-01T00:00:00Z <<<
";

    #[test]
    fn parses_common_gtld_format() {
        let subject = EntityRef::domain("example.com").unwrap();
        let outcome = parse(&subject, SAMPLE, "t");
        let count = |p| {
            outcome
                .observations
                .iter()
                .filter(|o| o.predicate == p)
                .count()
        };
        assert_eq!(count(Predicate::REGISTRATION_REGISTRAR), 1);
        assert_eq!(count(Predicate::REGISTRATION_CREATED), 1);
        assert_eq!(count(Predicate::REGISTRATION_EXPIRES), 1);
        assert_eq!(count(Predicate::REGISTRATION_NAMESERVER), 2);
        let status = outcome
            .observations
            .iter()
            .find(|o| o.predicate == Predicate::REGISTRATION_STATUS)
            .unwrap();
        assert_eq!(
            status.object,
            ObservationObject::Literal("clientTransferProhibited".into())
        );
        assert!(
            outcome
                .observations
                .iter()
                .all(|o| o.credibility == Credibility::POSSIBLE)
        );
        assert!(!format!("{:?}", outcome.observations).contains("persona@example.org"));
    }

    #[test]
    fn detects_unregistered_domains() {
        let subject = EntityRef::domain("example.com").unwrap();
        let outcome = parse(&subject, "No match for \"FREE.TEST\".", "t");
        assert!(outcome.observations.is_empty());
        assert_eq!(outcome.warnings.len(), 1);
    }

    #[test]
    fn reads_iana_referral() {
        let text = "% IANA WHOIS server\n\ndomain:       ES\n\nwhois:        whois.nic.es\nstatus:       ACTIVE\n";
        assert_eq!(referral_server(text).as_deref(), Some("whois.nic.es"));
        assert_eq!(referral_server("% nothing here"), None);
    }
}
