//! Datos de registro vía RDAP (RFC 9082/9083), con el bootstrap oficial de IANA (RFC 9224).
//!
//! Minimización de datos: solo se extraen registrador, fechas, estados y servidores de nombres.
//! Los contactos (registrante, administrativo, técnico) no se recogen.

use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::entity::registrable_domain;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net, NetError, RequestSpec};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::OnceCell;

use crate::SourceError;

pub const SOURCE: SourceInfo = SourceInfo {
    id: "rdap",
    name: "RDAP (registro del dominio)",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::A,
    independence_group: "registry",
    url: "https://data.iana.org/rdap/dns.json",
};

const BOOTSTRAP_URL: &str = "https://data.iana.org/rdap/dns.json";
const RDAP_JSON: &str = "application/rdap+json, application/json";
const METHOD: &str = "rdap-rfc9083";

static BOOTSTRAP: OnceCell<Bootstrap> = OnceCell::const_new();

#[derive(Debug, Deserialize)]
struct Bootstrap {
    services: Vec<(Vec<String>, Vec<String>)>,
}

impl Bootstrap {
    /// URL base del servicio RDAP del TLD (se prefiere HTTPS).
    fn base_for(&self, tld: &str) -> Option<&str> {
        self.services
            .iter()
            .find(|(tlds, _)| tlds.iter().any(|t| t.eq_ignore_ascii_case(tld)))
            .and_then(|(_, urls)| urls.iter().find(|u| u.starts_with("https://")))
            .map(String::as_str)
    }
}

async fn bootstrap(
    net: &Net,
    cancel: &CancellationToken,
) -> Result<&'static Bootstrap, SourceError> {
    BOOTSTRAP
        .get_or_try_init(|| async {
            let spec = RequestSpec {
                max_bytes: 2 * 1024 * 1024,
                ..RequestSpec::get("iana", BOOTSTRAP_URL)
            };
            let fetched = net.fetch(&spec, cancel).await?;
            serde_json::from_slice::<Bootstrap>(&fetched.body)
                .map_err(|e| SourceError::Parse(format!("bootstrap RDAP de IANA: {e}")))
        })
        .await
}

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
    let tld = registrable.rsplit('.').next().unwrap_or_default();
    let base = bootstrap(net, cancel).await?.base_for(tld).ok_or_else(|| {
        SourceError::Unsupported(ghost_core::tr!(
            "el registro de .{tld} no ofrece RDAP",
            "the .{tld} registry does not offer RDAP"
        ))
    })?;

    let url = format!("{}/domain/{registrable}", base.trim_end_matches('/'));
    let spec = RequestSpec {
        accept: RDAP_JSON,
        timeout: Duration::from_secs(20),
        min_interval: Duration::from_millis(500),
        ..RequestSpec::get("rdap", &url)
    };
    let fetched = match net.fetch(&spec, cancel).await {
        Err(NetError::Http { status: 404 }) => {
            return Err(SourceError::Unsupported(ghost_core::tr!(
                "el registro no tiene datos de {registrable} (HTTP 404)",
                "the registry has no data for {registrable} (HTTP 404)"
            )));
        }
        other => other?,
    };
    let subject = EntityRef::domain(&registrable).map_err(|e| SourceError::Parse(e.to_string()))?;
    let mut outcome = parse(&subject, &fetched.body, &fetched.fetched_at)?;
    outcome.artifacts.push(ArtifactDraft {
        fetched_at: fetched.fetched_at,
        request_summary: format!("GET {url}"),
        media_type: "application/rdap+json".into(),
        body: fetched.body,
    });
    if registrable != domain.canonical() {
        outcome.warnings.push(ghost_core::tr!(
            "Los datos de registro corresponden al dominio registrable {registrable}.",
            "The registration data belongs to the registrable domain {registrable}."
        ));
    }
    Ok(outcome)
}

/// Extrae las observaciones de una respuesta RDAP de dominio. El artefacto se añade aparte,
/// con índice 0.
pub fn parse(
    subject: &EntityRef,
    body: &[u8],
    observed_at: &str,
) -> Result<SourceOutcome, SourceError> {
    let doc: Value =
        serde_json::from_slice(body).map_err(|e| SourceError::Parse(format!("JSON RDAP: {e}")))?;
    if doc.get("objectClassName").and_then(Value::as_str) != Some("domain") {
        return Err(SourceError::Parse(
            "la respuesta RDAP no describe un dominio".into(),
        ));
    }

    let mut outcome = SourceOutcome {
        source: SOURCE,
        artifacts: Vec::new(),
        observations: Vec::new(),
        warnings: Vec::new(),
        notes: Vec::new(),
    };
    let mut push = |predicate, object, transformations: Vec<&'static str>, qualifiers| {
        outcome.observations.push(ObservationDraft {
            subject: subject.clone(),
            predicate,
            object,
            observed_at: observed_at.to_owned(),
            method: METHOD,
            credibility: Credibility::PROBABLE,
            transformations,
            qualifiers,
            artifact: Some(0),
        });
    };

    for event in doc
        .get("events")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let action = event.get("eventAction").and_then(Value::as_str);
        let date = event.get("eventDate").and_then(Value::as_str);
        let predicate = match action {
            Some("registration") => Predicate::REGISTRATION_CREATED,
            Some("expiration") => Predicate::REGISTRATION_EXPIRES,
            Some("last changed") => Predicate::REGISTRATION_UPDATED,
            _ => continue,
        };
        if let Some(date) = date {
            push(
                predicate,
                ObservationObject::Literal(date.to_owned()),
                vec![],
                json!({}),
            );
        }
    }

    for status in doc
        .get("status")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(status) = status.as_str() {
            push(
                Predicate::REGISTRATION_STATUS,
                ObservationObject::Literal(status.to_owned()),
                vec![],
                json!({}),
            );
        }
    }

    for ns in doc
        .get("nameservers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = ns.get("ldhName").and_then(Value::as_str) else {
            continue;
        };
        match EntityRef::domain(name) {
            Ok(entity) => push(
                Predicate::REGISTRATION_NAMESERVER,
                ObservationObject::Entity(entity),
                vec!["name-normalize"],
                json!({}),
            ),
            Err(e) => outcome
                .warnings
                .push(format!("servidor de nombres descartado «{name}» ({e})")),
        }
    }

    if let Some((name, iana_id)) = registrar(&doc) {
        match EntityRef::organization(&name) {
            Ok(entity) => {
                let qualifiers =
                    iana_id.map_or_else(|| json!({}), |id| json!({ "ianaRegistrarId": id }));
                push(
                    Predicate::REGISTRATION_REGISTRAR,
                    ObservationObject::Entity(entity),
                    vec!["vcard-fn", "whitespace-normalize"],
                    qualifiers,
                );
            }
            Err(e) => outcome
                .warnings
                .push(format!("registrador descartado ({e})")),
        }
    }

    if outcome.observations.is_empty() {
        outcome
            .warnings
            .push("La respuesta RDAP no contiene datos de registro utilizables.".into());
    }
    Ok(outcome)
}

/// Nombre (vCard `fn`) e identificador IANA de la entidad con rol `registrar`.
fn registrar(doc: &Value) -> Option<(String, Option<String>)> {
    let entities = doc.get("entities")?.as_array()?;
    let entity = entities.iter().find(|e| {
        e.get("roles")
            .and_then(Value::as_array)
            .is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some("registrar")))
    })?;
    let name = entity
        .get("vcardArray")
        .and_then(|v| v.get(1))
        .and_then(Value::as_array)
        .and_then(|props| {
            props
                .iter()
                .find(|p| p.get(0).and_then(Value::as_str) == Some("fn"))
        })
        .and_then(|p| p.get(3))
        .and_then(Value::as_str)?
        .to_owned();
    let iana_id = entity
        .get("publicIds")
        .and_then(Value::as_array)
        .and_then(|ids| {
            ids.iter()
                .find(|id| id.get("type").and_then(Value::as_str) == Some("IANA Registrar ID"))
        })
        .and_then(|id| id.get("identifier"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some((name, iana_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Respuesta de ejemplo con la estructura de RFC 9083 (datos ficticios).
    const SAMPLE: &str = r#"{
      "objectClassName": "domain",
      "ldhName": "EXAMPLE.COM",
      "status": ["client delete prohibited", "client transfer prohibited"],
      "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2026-08-14T07:01:44Z"},
        {"eventAction": "last update of RDAP database", "eventDate": "2026-12-01T00:00:00Z"}
      ],
      "nameservers": [
        {"objectClassName": "nameserver", "ldhName": "A.IANA-SERVERS.NET"},
        {"objectClassName": "nameserver", "ldhName": "B.IANA-SERVERS.NET"}
      ],
      "entities": [
        {
          "objectClassName": "entity",
          "roles": ["registrar"],
          "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
          "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]]]
        },
        {
          "objectClassName": "entity",
          "roles": ["registrant"],
          "vcardArray": ["vcard", [["fn", {}, "text", "Persona Privada"], ["email", {}, "text", "privado@example.org"]]]
        }
      ]
    }"#;

    fn subject() -> EntityRef {
        EntityRef::domain("example.com").unwrap()
    }

    #[test]
    fn extracts_registration_facts() {
        let outcome = parse(&subject(), SAMPLE.as_bytes(), "2026-12-01T00:00:00Z").unwrap();
        let count = |p| {
            outcome
                .observations
                .iter()
                .filter(|o| o.predicate == p)
                .count()
        };
        assert_eq!(count(Predicate::REGISTRATION_CREATED), 1);
        assert_eq!(count(Predicate::REGISTRATION_EXPIRES), 1);
        assert_eq!(count(Predicate::REGISTRATION_UPDATED), 1);
        assert_eq!(count(Predicate::REGISTRATION_STATUS), 2);
        assert_eq!(count(Predicate::REGISTRATION_NAMESERVER), 2);

        let registrar = outcome
            .observations
            .iter()
            .find(|o| o.predicate == Predicate::REGISTRATION_REGISTRAR)
            .unwrap();
        assert_eq!(registrar.qualifiers["ianaRegistrarId"], "376");
        assert!(matches!(&registrar.object, ObservationObject::Entity(e)
            if e.display() == "RESERVED-Internet Assigned Numbers Authority"));
    }

    #[test]
    fn never_collects_registrant_contacts() {
        let outcome = parse(&subject(), SAMPLE.as_bytes(), "t").unwrap();
        let text = format!("{:?}", outcome.observations);
        assert!(!text.contains("Persona Privada"));
        assert!(!text.contains("privado@example.org"));
    }

    #[test]
    fn rejects_non_domain_objects() {
        let body = br#"{"objectClassName": "nameserver"}"#;
        assert!(matches!(
            parse(&subject(), body, "t"),
            Err(SourceError::Parse(_))
        ));
        assert!(parse(&subject(), b"<html>", "t").is_err());
    }

    #[test]
    fn bootstrap_lookup_prefers_https() {
        let bootstrap: Bootstrap = serde_json::from_str(
            r#"{"services": [[["com", "net"], ["http://insecure/", "https://rdap.example/com/v1/"]]]}"#,
        )
        .unwrap();
        assert_eq!(
            bootstrap.base_for("COM"),
            Some("https://rdap.example/com/v1/")
        );
        assert_eq!(bootstrap.base_for("es"), None);
    }
}
