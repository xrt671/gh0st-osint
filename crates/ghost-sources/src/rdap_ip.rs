//! Registro de una dirección IP vía RDAP de los registros regionales (RIR), con el bootstrap
//! oficial de IANA (RFC 9224) y la extensión `cidr0` cuando el RIR la ofrece.
//!
//! Minimización de datos: se extraen el bloque, su nombre, identificador, país, tipo de
//! asignación, fechas y el nombre de la organización titular. Nunca contactos (correos,
//! teléfonos, direcciones postales) ni titulares que el RIR marque como personas.

use std::net::IpAddr;
use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::ip::{Cidr, range_to_cidrs};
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
    id: "rdap_ip",
    name: "RDAP (registro de la IP)",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::A,
    independence_group: "rir",
    url: "https://data.iana.org/rdap/",
};

/// La IP pertenece al bloque registrado.
pub const NETBLOCK: Predicate = Predicate::new("rir.netblock", Some("in_netblock"));
/// El bloque está asignado a la organización.
pub const ALLOCATED_TO: Predicate = Predicate::new("rir.allocated_to", Some("allocated_to"));
pub const NETWORK_NAME: Predicate = Predicate::new("rir.name", None);
pub const HANDLE: Predicate = Predicate::new("rir.handle", None);
pub const COUNTRY: Predicate = Predicate::new("rir.country", None);
pub const ALLOCATION: Predicate = Predicate::new("rir.allocation", None);
pub const RANGE: Predicate = Predicate::new("rir.range", None);
pub const REGISTERED: Predicate = Predicate::new("rir.registered", None);
pub const UPDATED: Predicate = Predicate::new("rir.updated", None);

const V4_BOOTSTRAP: &str = "https://data.iana.org/rdap/ipv4.json";
const V6_BOOTSTRAP: &str = "https://data.iana.org/rdap/ipv6.json";
const RDAP_JSON: &str = "application/rdap+json, application/json";
const METHOD: &str = "rdap-rfc9083-ip";

static V4: OnceCell<Bootstrap> = OnceCell::const_new();
static V6: OnceCell<Bootstrap> = OnceCell::const_new();

#[derive(Debug, Deserialize)]
struct Bootstrap {
    services: Vec<(Vec<String>, Vec<String>)>,
}

impl Bootstrap {
    /// Servicio RDAP del bloque más específico que contiene la IP (se prefiere HTTPS).
    fn base_for(&self, ip: IpAddr) -> Option<&str> {
        self.services
            .iter()
            .flat_map(|(blocks, urls)| blocks.iter().map(move |b| (b, urls)))
            .filter_map(|(block, urls)| {
                let cidr = Cidr::parse(block).ok()?;
                cidr.contains(ip).then_some((cidr.prefix_len(), urls))
            })
            .max_by_key(|(len, _)| *len)
            .and_then(|(_, urls)| urls.iter().find(|u| u.starts_with("https://")))
            .map(String::as_str)
    }
}

async fn bootstrap(
    net: &Net,
    ip: IpAddr,
    cancel: &CancellationToken,
) -> Result<&'static Bootstrap, SourceError> {
    let (cell, url) = match ip {
        IpAddr::V4(_) => (&V4, V4_BOOTSTRAP),
        IpAddr::V6(_) => (&V6, V6_BOOTSTRAP),
    };
    cell.get_or_try_init(|| async {
        let spec = RequestSpec {
            max_bytes: 2 * 1024 * 1024,
            ..RequestSpec::get("iana", url)
        };
        let fetched = net.fetch(&spec, cancel).await?;
        serde_json::from_slice::<Bootstrap>(&fetched.body)
            .map_err(|e| SourceError::Parse(format!("bootstrap RDAP de IANA: {e}")))
    })
    .await
}

pub async fn collect(
    net: &Net,
    ip: IpAddr,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let base = bootstrap(net, ip, cancel)
        .await?
        .base_for(ip)
        .ok_or_else(|| {
            SourceError::Unsupported(ghost_core::tr!(
                "ningún RIR publica RDAP para {ip}",
                "no RIR publishes RDAP for {ip}"
            ))
        })?;
    let url = format!("{}/ip/{ip}", base.trim_end_matches('/'));
    let spec = RequestSpec {
        accept: RDAP_JSON,
        timeout: Duration::from_secs(20),
        min_interval: Duration::from_millis(500),
        ..RequestSpec::get("rdap_ip", &url)
    };
    let fetched = match net.fetch(&spec, cancel).await {
        Err(NetError::Http { status: 404 }) => {
            return Err(SourceError::Unsupported(ghost_core::tr!(
                "el RIR no tiene datos de {ip} (HTTP 404)",
                "the RIR has no data for {ip} (HTTP 404)"
            )));
        }
        other => other?,
    };
    let mut outcome = parse(ip, &fetched.body, &fetched.fetched_at)?;
    outcome.artifacts.push(ArtifactDraft {
        fetched_at: fetched.fetched_at,
        request_summary: format!("GET {url} → {}", fetched.final_url),
        media_type: "application/rdap+json".into(),
        body: fetched.body,
    });
    Ok(outcome)
}

/// Extrae las observaciones de una respuesta RDAP `ip network`. El artefacto se añade aparte,
/// con índice 0.
pub fn parse(ip: IpAddr, body: &[u8], observed_at: &str) -> Result<SourceOutcome, SourceError> {
    let doc: Value = serde_json::from_slice(body)
        .map_err(|e| SourceError::Parse(format!("JSON no válido: {e}")))?;
    if doc.get("objectClassName").and_then(Value::as_str) != Some("ip network") {
        return Err(SourceError::Parse(
            "la respuesta no es un objeto «ip network»".into(),
        ));
    }
    let mut outcome = SourceOutcome {
        source: SOURCE,
        artifacts: Vec::new(),
        observations: Vec::new(),
        warnings: Vec::new(),
        notes: Vec::new(),
    };
    let subject = EntityRef::from_ip(ip);
    let observation = |subject: &EntityRef,
                       predicate: Predicate,
                       object: ObservationObject,
                       transformations: Vec<&'static str>,
                       qualifiers: Value| ObservationDraft {
        subject: subject.clone(),
        predicate,
        object,
        observed_at: observed_at.to_owned(),
        method: METHOD,
        credibility: Credibility::PROBABLE,
        transformations,
        qualifiers,
        artifact: Some(0),
    };

    let start = text(&doc, "startAddress").and_then(|s| s.parse::<IpAddr>().ok());
    let end = text(&doc, "endAddress").and_then(|s| s.parse::<IpAddr>().ok());
    let Some(cidr) = block_for(&doc, ip, start, end) else {
        return Err(SourceError::Parse(
            "la respuesta no indica el bloque de red".into(),
        ));
    };
    let block = EntityRef::netblock(cidr);
    outcome.observations.push(observation(
        &subject,
        NETBLOCK,
        ObservationObject::Entity(block.clone()),
        vec!["cidr-normalize"],
        json!({}),
    ));

    let mut literal = |predicate: Predicate, value: Option<String>| {
        if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
            outcome.observations.push(observation(
                &block,
                predicate,
                ObservationObject::Literal(value.trim().to_owned()),
                vec![],
                json!({}),
            ));
        }
    };
    if let (Some(start), Some(end)) = (start, end) {
        literal(RANGE, Some(format!("{start} – {end}")));
    }
    literal(NETWORK_NAME, text(&doc, "name"));
    literal(HANDLE, text(&doc, "handle"));
    literal(COUNTRY, text(&doc, "country").map(|c| c.to_uppercase()));
    literal(ALLOCATION, text(&doc, "type"));
    literal(REGISTERED, event(&doc, "registration"));
    literal(UPDATED, event(&doc, "last changed"));

    match holder(&doc) {
        Holder::Organization(name) => match EntityRef::organization(&name) {
            Ok(org) => outcome.observations.push(observation(
                &block,
                ALLOCATED_TO,
                ObservationObject::Entity(org),
                vec!["whitespace-normalize"],
                json!({}),
            )),
            Err(_) => outcome
                .notes
                .push("El titular del bloque no tiene nombre.".into()),
        },
        Holder::Person => outcome.notes.push(
            ghost_core::tr!("El RIR identifica al titular del bloque como persona: su nombre no se recoge (minimización de datos).", "The RIR identifies the block holder as a person: their name is not collected (data minimization)."),
        ),
        Holder::None => {}
    }
    Ok(outcome)
}

fn text(doc: &Value, key: &str) -> Option<String> {
    doc.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn event(doc: &Value, action: &str) -> Option<String> {
    doc.get("events")?
        .as_array()?
        .iter()
        .find(|e| e.get("eventAction").and_then(Value::as_str) == Some(action))
        .and_then(|e| e.get("eventDate"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Bloque que contiene la IP: de `cidr0_cidrs` si existe; si no, del rango inicio–fin.
fn block_for(doc: &Value, ip: IpAddr, start: Option<IpAddr>, end: Option<IpAddr>) -> Option<Cidr> {
    let from_cidr0 = doc
        .get("cidr0_cidrs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let prefix = c
                .get("v4prefix")
                .or_else(|| c.get("v6prefix"))
                .and_then(Value::as_str)?;
            let len = u8::try_from(c.get("length")?.as_u64()?).ok()?;
            Cidr::new(prefix.parse().ok()?, len).ok()
        })
        .find(|cidr| cidr.contains(ip));
    from_cidr0.or_else(|| {
        let cidrs = range_to_cidrs(start?, end?);
        cidrs
            .iter()
            .copied()
            .find(|c| c.contains(ip))
            .or_else(|| cidrs.first().copied())
    })
}

enum Holder {
    Organization(String),
    Person,
    None,
}

/// Titular del bloque (rol `registrant`). Solo se devuelve el nombre si es una organización.
fn holder(doc: &Value) -> Holder {
    let Some(entity) = doc
        .get("entities")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|e| {
            e.get("roles")
                .and_then(Value::as_array)
                .is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some("registrant")))
        })
    else {
        return Holder::None;
    };
    let props = entity
        .get("vcardArray")
        .and_then(|v| v.get(1))
        .and_then(Value::as_array);
    let prop = |name: &str| {
        props.and_then(|props| {
            props
                .iter()
                .find(|p| p.get(0).and_then(Value::as_str) == Some(name))
                .and_then(|p| p.get(3))
                .and_then(Value::as_str)
        })
    };
    if prop("kind").is_some_and(|k| k.eq_ignore_ascii_case("individual")) {
        return Holder::Person;
    }
    prop("fn")
        .or_else(|| prop("org"))
        .map_or(Holder::None, |name| Holder::Organization(name.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Estructura de RFC 9083 + cidr0 (datos ficticios sobre un rango de documentación).
    const SAMPLE: &str = r#"{
      "objectClassName": "ip network",
      "handle": "NET-192-0-2-0-1",
      "startAddress": "192.0.2.0",
      "endAddress": "192.0.2.255",
      "ipVersion": "v4",
      "name": "EXAMPLE-NET",
      "type": "DIRECT ALLOCATION",
      "country": "us",
      "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}],
      "events": [
        {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2024-05-01T00:00:00Z"}
      ],
      "entities": [
        {"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
          ["fn", {}, "text", "Example  Networks LLC"], ["kind", {}, "text", "org"],
          ["adr", {"label": "1 Main St"}, "text", ["", "", "", "", "", "", ""]]]]},
        {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"],
          ["email", {}, "text", "abuse@example.net"]]]}
      ]
    }"#;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn values(outcome: &SourceOutcome, predicate: Predicate) -> Vec<String> {
        outcome
            .observations
            .iter()
            .filter(|o| o.predicate == predicate)
            .map(|o| match &o.object {
                ObservationObject::Entity(e) => e.canonical().to_owned(),
                ObservationObject::Literal(v) => v.clone(),
            })
            .collect()
    }

    #[test]
    fn extracts_block_holder_and_details() {
        let outcome = parse(ip("192.0.2.10"), SAMPLE.as_bytes(), "2026-12-01T00:00:00Z").unwrap();
        assert_eq!(values(&outcome, NETBLOCK), ["192.0.2.0/24"]);
        assert_eq!(values(&outcome, ALLOCATED_TO), ["example networks llc"]);
        assert_eq!(values(&outcome, NETWORK_NAME), ["EXAMPLE-NET"]);
        assert_eq!(values(&outcome, COUNTRY), ["US"]);
        assert_eq!(values(&outcome, RANGE), ["192.0.2.0 – 192.0.2.255"]);
        assert_eq!(values(&outcome, REGISTERED), ["2010-01-01T00:00:00Z"]);
        // Los detalles describen el bloque, no la IP.
        let name = outcome
            .observations
            .iter()
            .find(|o| o.predicate == NETWORK_NAME)
            .unwrap();
        assert_eq!(name.subject.canonical(), "192.0.2.0/24");
    }

    #[test]
    fn never_collects_contacts() {
        let outcome = parse(ip("192.0.2.10"), SAMPLE.as_bytes(), "t").unwrap();
        let text = format!("{:?}", outcome.observations);
        assert!(!text.contains("abuse@example.net"));
        assert!(!text.contains("1 Main St"));
    }

    #[test]
    fn people_are_not_named() {
        let body = SAMPLE.replace(
            r#"["kind", {}, "text", "org"]"#,
            r#"["kind", {}, "text", "individual"]"#,
        );
        let outcome = parse(ip("192.0.2.10"), body.as_bytes(), "t").unwrap();
        assert!(values(&outcome, ALLOCATED_TO).is_empty());
        assert_eq!(outcome.notes.len(), 1);
    }

    #[test]
    fn falls_back_to_the_range_without_cidr0() {
        let mut doc: Value = serde_json::from_str(SAMPLE).unwrap();
        doc.as_object_mut().unwrap().remove("cidr0_cidrs");
        doc["startAddress"] = json!("10.0.0.0");
        doc["endAddress"] = json!("10.0.2.255");
        let outcome = parse(ip("10.0.2.9"), doc.to_string().as_bytes(), "t").unwrap();
        assert_eq!(values(&outcome, NETBLOCK), ["10.0.2.0/24"]);
    }

    #[test]
    fn rejects_other_objects() {
        assert!(parse(ip("192.0.2.1"), br#"{"objectClassName":"domain"}"#, "t").is_err());
    }

    #[test]
    fn bootstrap_picks_the_most_specific_block() {
        let bootstrap: Bootstrap = serde_json::from_str(
            r#"{"services": [
                [["41.0.0.0/8"], ["https://rdap.afrinic.net/rdap/", "http://rdap.afrinic.net/rdap/"]],
                [["8.0.0.0/8"], ["https://rdap.arin.net/registry/"]],
                [["8.8.0.0/16"], ["https://rdap.example/"]]
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            bootstrap.base_for(ip("8.8.8.8")),
            Some("https://rdap.example/")
        );
        assert_eq!(
            bootstrap.base_for(ip("41.1.1.1")),
            Some("https://rdap.afrinic.net/rdap/")
        );
        assert_eq!(bootstrap.base_for(ip("1.1.1.1")), None);
    }
}
