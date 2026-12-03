//! Sistema autónomo (AS) que anuncia una IP en BGP y su titular.
//!
//! - **Team Cymru IP-to-ASN** por DNS (`origin.asn.cymru.com`), a través del resolvedor DoH
//!   configurado: ni el objetivo ni Cymru ven la IP del investigador.
//! - **RIPEstat** (`network-info` + `as-overview`) como alternativa.
//!
//! Ambas parten de tablas BGP públicas; ninguna toca el objetivo.

use std::net::IpAddr;
use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::ip::{Cidr, parse_asn};
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_net::dns::{DnsAnswer, RecordKind};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::{Value, json};

use crate::SourceError;

pub const CYMRU: SourceInfo = SourceInfo {
    id: "team_cymru",
    name: "Team Cymru IP-to-ASN",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "bgp_cymru",
    url: "https://www.team-cymru.com/ip-asn-mapping",
};

pub const RIPESTAT: SourceInfo = SourceInfo {
    id: "ripestat",
    name: "RIPEstat",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "bgp_ris",
    url: "https://stat.ripe.net/",
};

/// La IP está anunciada en BGP por el AS.
pub const ORIGIN: Predicate = Predicate::new("bgp.origin", Some("announced_by"));
/// Prefijo BGP más específico que contiene la IP.
pub const PREFIX: Predicate = Predicate::new("bgp.prefix", Some("in_netblock"));
/// El prefijo lo anuncia el AS.
pub const PREFIX_ORIGIN: Predicate = Predicate::new("bgp.announced_by", Some("announced_by"));
/// Organización que opera el AS (derivada del nombre del AS).
pub const HOLDER: Predicate = Predicate::new("asn.holder", Some("operated_by"));
pub const AS_NAME: Predicate = Predicate::new("asn.name", None);
pub const AS_COUNTRY: Predicate = Predicate::new("asn.country", None);
pub const AS_REGISTRY: Predicate = Predicate::new("asn.registry", None);
pub const AS_ALLOCATED: Predicate = Predicate::new("asn.allocated", None);

/// Máximo de AS distintos que se describen (un prefijo con varios orígenes, MOAS).
const MAX_ASNS: usize = 4;

/// Origen BGP de la IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub asns: Vec<u32>,
    pub prefix: Option<Cidr>,
}

/// Datos de un AS.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AsInfo {
    pub asn: u32,
    /// Nombre tal como lo publica la fuente (`GOOGLE, US`, `GOOGLE - Google LLC`).
    pub name: Option<String>,
    pub country: Option<String>,
    pub registry: Option<String>,
    pub allocated: Option<String>,
}

// ── Team Cymru ─────────────────────────────────────────────────────────────────────────────

/// Nombre DNS de la consulta de origen: `8.8.8.8` → `8.8.8.8.origin.asn.cymru.com` invertido.
pub fn cymru_origin_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => format!("{}.origin.asn.cymru.com", crate::reverse_labels(ip)),
        IpAddr::V6(_) => format!("{}.origin6.asn.cymru.com", crate::reverse_labels(ip)),
    }
}

/// `15169 36040 | 8.8.8.0/24 | US | arin | 2023-12-28`
pub fn parse_cymru_origin(txt: &str) -> Option<Origin> {
    let fields: Vec<&str> = txt.split('|').map(str::trim).collect();
    let asns: Vec<u32> = fields
        .first()?
        .split_whitespace()
        .filter_map(|a| parse_asn(a).ok())
        .collect();
    if asns.is_empty() {
        return None;
    }
    Some(Origin {
        asns,
        prefix: fields.get(1).and_then(|p| Cidr::parse(p).ok()),
    })
}

/// `15169 | US | arin | 2000-03-30 | GOOGLE, US`
pub fn parse_cymru_as(txt: &str) -> Option<AsInfo> {
    let fields: Vec<&str> = txt.split('|').map(str::trim).collect();
    let non_empty = |i: usize| {
        fields
            .get(i)
            .filter(|v| !v.is_empty())
            .map(|v| (*v).to_owned())
    };
    Some(AsInfo {
        asn: parse_asn(fields.first()?).ok()?,
        country: non_empty(1).map(|c| c.to_uppercase()),
        registry: non_empty(2),
        allocated: non_empty(3),
        name: non_empty(4),
    })
}

pub async fn collect_cymru(
    net: &Net,
    ip: IpAddr,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let mut artifacts = Vec::new();
    let origin_answer = net
        .dns_query(&cymru_origin_name(ip), RecordKind::Txt, cancel)
        .await?;
    artifacts.push(dns_artifact(&origin_answer));
    // Varias respuestas = varios prefijos; el más específico es el que se usa en BGP.
    let origin = origin_answer
        .records
        .iter()
        .filter_map(|r| parse_cymru_origin(&r.value))
        .max_by_key(|o| o.prefix.map_or(0, |p| p.prefix_len()));
    // Sin respuesta no significa «no anunciada»: el DNS de Cymru falla a veces (SERVFAIL).
    // Se devuelve error para que el motor pruebe la alternativa, que sí distingue ambos casos.
    let Some(origin) = origin else {
        return Err(SourceError::Unsupported(ghost_core::tr!(
            "Team Cymru no devolvió datos (respuesta DNS {})",
            "Team Cymru returned no data (DNS answer {})",
            origin_answer.response_code
        )));
    };

    let mut infos = Vec::new();
    let mut warnings = Vec::new();
    for asn in origin.asns.iter().take(MAX_ASNS) {
        match net
            .dns_query(&format!("AS{asn}.asn.cymru.com"), RecordKind::Txt, cancel)
            .await
        {
            Ok(answer) => {
                artifacts.push(dns_artifact(&answer));
                if let Some(info) = answer.records.iter().find_map(|r| parse_cymru_as(&r.value)) {
                    infos.push((info, artifacts.len() - 1));
                }
            }
            Err(ghost_net::NetError::Cancelled) => {
                return Err(SourceError::Net(ghost_net::NetError::Cancelled));
            }
            Err(error) => warnings.push(format!("AS{asn}: {error}")),
        }
    }
    let mut outcome = build_outcome(CYMRU, ip, &origin, &infos, artifacts, "cymru-dns-txt");
    outcome.warnings.extend(warnings);
    Ok(outcome)
}

fn dns_artifact(answer: &DnsAnswer) -> ArtifactDraft {
    ArtifactDraft {
        fetched_at: answer.fetched_at.clone(),
        request_summary: format!("POST {} {} TXT", answer.resolver, answer.query_name),
        media_type: "application/dns-message".into(),
        body: answer.wire.clone(),
    }
}

// ── RIPEstat ───────────────────────────────────────────────────────────────────────────────

const RIPESTAT_BASE: &str = "https://stat.ripe.net/data";
/// RIPEstat pide identificar la aplicación; es un nombre genérico, sin datos del usuario.
const SOURCE_APP: &str = "gh0st-osint";

pub fn parse_ripestat_network(body: &[u8]) -> Result<Origin, SourceError> {
    let doc: Value = serde_json::from_slice(body)
        .map_err(|e| SourceError::Parse(format!("JSON no válido: {e}")))?;
    let data = doc
        .get("data")
        .ok_or_else(|| SourceError::Parse("falta «data»".into()))?;
    let asns = data
        .get("asns")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|a| match a {
            Value::String(s) => parse_asn(s).ok(),
            Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
            _ => None,
        })
        .filter(|n| ghost_core::ip::is_public_asn(*n))
        .collect();
    let prefix = data
        .get("prefix")
        .and_then(Value::as_str)
        .and_then(|p| Cidr::parse(p).ok());
    Ok(Origin { asns, prefix })
}

pub fn parse_ripestat_overview(asn: u32, body: &[u8]) -> Result<AsInfo, SourceError> {
    let doc: Value = serde_json::from_slice(body)
        .map_err(|e| SourceError::Parse(format!("JSON no válido: {e}")))?;
    let name = doc
        .pointer("/data/holder")
        .and_then(Value::as_str)
        .filter(|h| !h.trim().is_empty())
        .map(str::to_owned);
    Ok(AsInfo {
        asn,
        name,
        ..AsInfo::default()
    })
}

pub async fn collect_ripestat(
    net: &Net,
    ip: IpAddr,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    fn spec(url: &str) -> RequestSpec<'_> {
        RequestSpec {
            timeout: Duration::from_secs(20),
            min_interval: Duration::from_millis(250),
            ..RequestSpec::get("ripestat", url)
        }
    }
    let url =
        format!("{RIPESTAT_BASE}/network-info/data.json?resource={ip}&sourceapp={SOURCE_APP}");
    let fetched = net.fetch(&spec(&url), cancel).await?;
    let origin = parse_ripestat_network(&fetched.body)?;
    let mut artifacts = vec![ArtifactDraft {
        fetched_at: fetched.fetched_at,
        request_summary: format!("GET {url}"),
        media_type: "application/json".into(),
        body: fetched.body,
    }];
    if origin.asns.is_empty() {
        return Ok(not_announced(RIPESTAT, ip, artifacts));
    }
    let mut infos = Vec::new();
    let mut warnings = Vec::new();
    for asn in origin.asns.iter().take(MAX_ASNS) {
        let url = format!(
            "{RIPESTAT_BASE}/as-overview/data.json?resource=AS{asn}&sourceapp={SOURCE_APP}"
        );
        match net.fetch(&spec(&url), cancel).await {
            Ok(fetched) => {
                match parse_ripestat_overview(*asn, &fetched.body) {
                    Ok(info) => infos.push((info, artifacts.len())),
                    Err(error) => warnings.push(format!("AS{asn}: {error}")),
                }
                artifacts.push(ArtifactDraft {
                    fetched_at: fetched.fetched_at,
                    request_summary: format!("GET {url}"),
                    media_type: "application/json".into(),
                    body: fetched.body,
                });
            }
            Err(ghost_net::NetError::Cancelled) => {
                return Err(SourceError::Net(ghost_net::NetError::Cancelled));
            }
            Err(error) => warnings.push(format!("AS{asn}: {error}")),
        }
    }
    let mut outcome = build_outcome(RIPESTAT, ip, &origin, &infos, artifacts, "ripestat-api");
    outcome.warnings.extend(warnings);
    Ok(outcome)
}

// ── Común ──────────────────────────────────────────────────────────────────────────────────

fn not_announced(source: SourceInfo, ip: IpAddr, artifacts: Vec<ArtifactDraft>) -> SourceOutcome {
    SourceOutcome {
        source,
        artifacts,
        observations: Vec::new(),
        warnings: Vec::new(),
        notes: vec![format!("{ip} no aparece anunciada en BGP.")],
    }
}

/// Organización a partir del nombre de un AS: `GOOGLE - Google LLC` → `Google LLC`;
/// `AMAZON-02, US` → `AMAZON-02`.
pub fn organization_from_as_name(name: &str) -> Option<String> {
    let name = name.trim();
    let name = match name.rsplit_once(", ") {
        Some((rest, cc)) if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_uppercase()) => rest,
        _ => name,
    };
    let name = name.split_once(" - ").map_or(name, |(_, org)| org).trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// `infos`: datos de cada AS con el índice del artefacto del que proceden. El artefacto 0 es
/// la consulta de origen.
pub fn build_outcome(
    source: SourceInfo,
    ip: IpAddr,
    origin: &Origin,
    infos: &[(AsInfo, usize)],
    artifacts: Vec<ArtifactDraft>,
    method: &'static str,
) -> SourceOutcome {
    let observed_at = artifacts
        .first()
        .map(|a| a.fetched_at.clone())
        .unwrap_or_default();
    let mut observations = Vec::new();
    let mut push = |subject: &EntityRef,
                    predicate: Predicate,
                    object: ObservationObject,
                    credibility: Credibility,
                    transformations: Vec<&'static str>,
                    artifact: usize| {
        observations.push(ObservationDraft {
            subject: subject.clone(),
            predicate,
            object,
            observed_at: observed_at.clone(),
            method,
            credibility,
            transformations,
            qualifiers: json!({}),
            artifact: Some(artifact),
        });
    };
    let subject = EntityRef::from_ip(ip);
    let prefix = origin.prefix.map(EntityRef::netblock);
    if let Some(prefix) = &prefix {
        push(
            &subject,
            PREFIX,
            ObservationObject::Entity(prefix.clone()),
            Credibility::PROBABLE,
            vec!["cidr-normalize"],
            0,
        );
    }
    for asn in origin.asns.iter().take(MAX_ASNS) {
        let Ok(as_entity) = EntityRef::asn(*asn) else {
            continue;
        };
        push(
            &subject,
            ORIGIN,
            ObservationObject::Entity(as_entity.clone()),
            Credibility::PROBABLE,
            vec![],
            0,
        );
        if let Some(prefix) = &prefix {
            push(
                prefix,
                PREFIX_ORIGIN,
                ObservationObject::Entity(as_entity.clone()),
                Credibility::PROBABLE,
                vec![],
                0,
            );
        }
        let Some((info, artifact)) = infos.iter().find(|(i, _)| i.asn == *asn) else {
            continue;
        };
        let artifact = *artifact;
        let mut literal = |predicate, value: &Option<String>| {
            if let Some(value) = value {
                push(
                    &as_entity,
                    predicate,
                    ObservationObject::Literal(value.clone()),
                    Credibility::PROBABLE,
                    vec![],
                    artifact,
                );
            }
        };
        literal(AS_NAME, &info.name);
        literal(AS_COUNTRY, &info.country);
        literal(AS_REGISTRY, &info.registry);
        literal(AS_ALLOCATED, &info.allocated);
        if let Some(org) = info
            .name
            .as_deref()
            .and_then(organization_from_as_name)
            .and_then(|n| EntityRef::organization(&n).ok())
        {
            // Nombre derivado de texto libre: credibilidad menor.
            push(
                &as_entity,
                HOLDER,
                ObservationObject::Entity(org),
                Credibility::POSSIBLE,
                vec!["as-name-to-organization"],
                artifact,
            );
        }
    }
    SourceOutcome {
        source,
        artifacts,
        observations,
        warnings: Vec::new(),
        notes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn builds_cymru_query_names() {
        assert_eq!(
            cymru_origin_name(ip("8.8.4.4")),
            "4.4.8.8.origin.asn.cymru.com"
        );
        assert!(
            cymru_origin_name(ip("2001:4860::8888"))
                .ends_with("0.6.8.4.1.0.0.2.origin6.asn.cymru.com")
        );
    }

    #[test]
    fn parses_cymru_records() {
        let origin =
            parse_cymru_origin("15169 36040 | 8.8.8.0/24 | US | arin | 2023-12-28").unwrap();
        assert_eq!(origin.asns, [15_169, 36_040]);
        assert_eq!(origin.prefix.unwrap().to_string(), "8.8.8.0/24");
        assert!(parse_cymru_origin("NA | | | |").is_none());

        let info = parse_cymru_as("15169 | US | arin | 2000-03-30 | GOOGLE, US").unwrap();
        assert_eq!(info.asn, 15_169);
        assert_eq!(info.name.as_deref(), Some("GOOGLE, US"));
        assert_eq!(info.registry.as_deref(), Some("arin"));
    }

    #[test]
    fn parses_ripestat() {
        let origin = parse_ripestat_network(
            br#"{"data":{"asns":["13335"],"prefix":"1.1.1.0/24"},"status":"ok"}"#,
        )
        .unwrap();
        assert_eq!(origin.asns, [13_335]);
        let info = parse_ripestat_overview(
            13_335,
            br#"{"data":{"holder":"CLOUDFLARENET - Cloudflare, Inc.","announced":true}}"#,
        )
        .unwrap();
        assert_eq!(
            info.name.as_deref(),
            Some("CLOUDFLARENET - Cloudflare, Inc.")
        );
    }

    #[test]
    fn organizations_come_from_as_names() {
        assert_eq!(
            organization_from_as_name("GOOGLE - Google LLC").as_deref(),
            Some("Google LLC")
        );
        assert_eq!(
            organization_from_as_name("AMAZON-02, US").as_deref(),
            Some("AMAZON-02")
        );
        assert_eq!(
            organization_from_as_name("CLOUDFLARENET - Cloudflare, Inc., US").as_deref(),
            Some("Cloudflare, Inc.")
        );
        assert_eq!(organization_from_as_name("  "), None);
    }

    #[test]
    fn outcome_links_ip_prefix_asn_and_holder() {
        let origin = Origin {
            asns: vec![15_169],
            prefix: Cidr::parse("8.8.8.0/24").ok(),
        };
        let info = AsInfo {
            asn: 15_169,
            name: Some("GOOGLE, US".into()),
            country: Some("US".into()),
            ..AsInfo::default()
        };
        let artifact = ArtifactDraft {
            fetched_at: "t".into(),
            request_summary: String::new(),
            media_type: String::new(),
            body: Vec::new(),
        };
        let outcome = build_outcome(
            CYMRU,
            ip("8.8.8.8"),
            &origin,
            &[(info, 1)],
            vec![artifact.clone(), artifact],
            "test",
        );
        let preds: Vec<&str> = outcome
            .observations
            .iter()
            .map(|o| o.predicate.as_str())
            .collect();
        assert_eq!(
            preds,
            [
                "bgp.prefix",
                "bgp.origin",
                "bgp.announced_by",
                "asn.name",
                "asn.country",
                "asn.holder"
            ]
        );
        let holder = outcome.observations.last().unwrap();
        assert_eq!(holder.credibility, Credibility::POSSIBLE);
        assert_eq!(holder.artifact, Some(1));
    }
}
