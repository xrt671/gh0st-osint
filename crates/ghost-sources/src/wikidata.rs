//! Wikidata: datos públicos de una organización localizada por su LEI (propiedad P1278), sin
//! búsquedas por nombre (ambiguas).
//!
//! Se extraen solo datos de la organización: web oficial (→ dominio), descripción, sector,
//! fundación, país, sede, cotización, cuentas corporativas en redes, matriz y filiales. No se
//! extraen personas (fundadores, directivos, accionistas individuales).
//!
//! Es una base de datos colaborativa: fiabilidad C y credibilidad «posible».

use std::collections::BTreeSet;
use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::{Value, json};

use crate::SourceError;
use crate::gleif::PARENT;

pub const SOURCE: SourceInfo = SourceInfo {
    id: "wikidata",
    name: "Wikidata",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::C,
    independence_group: "wikidata",
    url: "https://www.wikidata.org/w/api.php",
};

const API: &str = "https://www.wikidata.org/w/api.php";
/// Entidades por petición de etiquetas (máximo de la API).
const MAX_LABELS: usize = 50;
pub const MAX_SUBSIDIARIES: usize = 40;

pub const ITEM: Predicate = Predicate::new("org.wikidata", None);
pub const WEBSITE: Predicate = Predicate::new("org.website", Some("official_website"));
pub const DESCRIPTION: Predicate = Predicate::new("org.description", None);
pub const INDUSTRY: Predicate = Predicate::new("org.industry", None);
pub const INCEPTION: Predicate = Predicate::new("org.inception", None);
pub const HEADQUARTERS: Predicate = Predicate::new("org.headquarters", None);
pub const COUNTRY_NAME: Predicate = Predicate::new("org.country_name", None);
pub const LISTING: Predicate = Predicate::new("org.listing", None);
/// Cuenta corporativa: `plataforma:identificador`.
pub const SOCIAL: Predicate = Predicate::new("org.social", None);

/// Cuentas corporativas que se extraen (propiedad → plataforma).
const SOCIAL_PROPERTIES: &[(&str, &str)] = &[
    ("P2002", "x"),
    ("P4264", "linkedin"),
    ("P2013", "facebook"),
    ("P2003", "instagram"),
    ("P2397", "youtube"),
    ("P2037", "github"),
];

fn spec(url: &str) -> RequestSpec<'_> {
    RequestSpec {
        timeout: Duration::from_secs(30),
        min_interval: Duration::from_millis(500),
        max_bytes: 16 * 1024 * 1024,
        ..RequestSpec::get("wikidata", url)
    }
}

fn api_url(params: &[(&str, &str)]) -> Result<String, SourceError> {
    let mut all = vec![("format", "json"), ("formatversion", "2")];
    all.extend_from_slice(params);
    url::Url::parse_with_params(API, &all)
        .map(String::from)
        .map_err(|e| SourceError::Parse(e.to_string()))
}

/// Identificadores (`Q…`) de los elementos con ese LEI.
pub fn parse_search(body: &[u8]) -> Result<Vec<String>, SourceError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|e| SourceError::Parse(format!("Wikidata: {e}")))?;
    Ok(value["query"]["search"]
        .as_array()
        .ok_or_else(|| SourceError::Parse("Wikidata: respuesta de búsqueda inesperada".into()))?
        .iter()
        .filter_map(|r| r["title"].as_str())
        .filter(|t| is_qid(t))
        .map(str::to_owned)
        .collect())
}

fn is_qid(value: &str) -> bool {
    value.len() > 1 && value.starts_with('Q') && value[1..].bytes().all(|b| b.is_ascii_digit())
}

/// Declaraciones vigentes de una propiedad: sin las obsoletas y sin las que tienen fecha de fin
/// (P582). Si hay preferidas, solo esas.
fn statements<'a>(entity: &'a Value, property: &str) -> Vec<&'a Value> {
    let all: Vec<&Value> = entity["claims"][property]
        .as_array()
        .map(|s| s.iter().collect())
        .unwrap_or_default();
    let live: Vec<&Value> = all
        .into_iter()
        .filter(|s| s["rank"] != "deprecated" && s["qualifiers"]["P582"].is_null())
        .collect();
    let preferred: Vec<&Value> = live
        .iter()
        .copied()
        .filter(|s| s["rank"] == "preferred")
        .collect();
    if preferred.is_empty() {
        live
    } else {
        preferred
    }
}

fn value_of(statement: &Value) -> &Value {
    &statement["mainsnak"]["datavalue"]["value"]
}

fn item_ids(entity: &Value, property: &str) -> Vec<String> {
    statements(entity, property)
        .into_iter()
        .filter_map(|s| value_of(s)["id"].as_str().map(str::to_owned))
        .collect()
}

fn strings(entity: &Value, property: &str) -> Vec<String> {
    statements(entity, property)
        .into_iter()
        .filter_map(|s| value_of(s).as_str().map(str::to_owned))
        .collect()
}

/// Etiqueta en español o, si no hay, en inglés.
fn label(entity: &Value, field: &str) -> Option<String> {
    ["es", "en"]
        .iter()
        .find_map(|lang| {
            entity[field][*lang]["value"]
                .as_str()
                .or_else(|| entity[field][*lang].as_str())
        })
        .map(str::to_owned)
}

/// Fecha de Wikidata (`+1924-04-19T00:00:00Z`, precisión 9 = año, 10 = mes, 11 = día).
fn date(value: &Value) -> Option<String> {
    let time = value["time"].as_str()?.trim_start_matches('+');
    let precision = value["precision"].as_u64().unwrap_or(11);
    let date = time.split('T').next()?;
    Some(match precision {
        0..=9 => date.get(..4)?.to_owned(),
        10 => date.get(..7)?.to_owned(),
        _ => date.to_owned(),
    })
}

/// Datos de la organización en un elemento de `wbgetentities`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Item {
    pub qid: String,
    pub label: Option<String>,
    pub description: Option<String>,
    pub websites: Vec<String>,
    pub inception: Option<String>,
    /// Elementos referenciados (sus etiquetas se piden aparte).
    pub industries: Vec<String>,
    pub countries: Vec<String>,
    pub headquarters: Vec<String>,
    pub parents: Vec<String>,
    pub subsidiaries: Vec<String>,
    /// (bolsa, símbolo)
    pub listings: Vec<(String, Option<String>)>,
    pub social: Vec<(String, String)>,
}

impl Item {
    /// Elementos cuyas etiquetas hacen falta.
    pub fn referenced(&self) -> Vec<String> {
        let mut ids: BTreeSet<String> = BTreeSet::new();
        ids.extend(self.industries.iter().cloned());
        ids.extend(self.countries.iter().cloned());
        ids.extend(self.headquarters.iter().cloned());
        ids.extend(self.parents.iter().cloned());
        ids.extend(self.subsidiaries.iter().take(MAX_SUBSIDIARIES).cloned());
        ids.extend(self.listings.iter().map(|(exchange, _)| exchange.clone()));
        ids.into_iter().take(MAX_LABELS).collect()
    }
}

pub fn parse_item(body: &[u8], qid: &str) -> Result<Item, SourceError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|e| SourceError::Parse(format!("Wikidata: {e}")))?;
    let entity = &value["entities"][qid];
    if entity.is_null() || entity.get("missing").is_some() {
        return Err(SourceError::Parse(format!("Wikidata: {qid} no existe")));
    }
    Ok(Item {
        qid: qid.to_owned(),
        label: label(entity, "labels"),
        description: label(entity, "descriptions"),
        websites: strings(entity, "P856"),
        inception: statements(entity, "P571")
            .first()
            .and_then(|s| date(value_of(s))),
        industries: item_ids(entity, "P452"),
        countries: item_ids(entity, "P17"),
        headquarters: item_ids(entity, "P159"),
        parents: item_ids(entity, "P749"),
        subsidiaries: item_ids(entity, "P355"),
        listings: statements(entity, "P414")
            .into_iter()
            .filter_map(|s| {
                let exchange = value_of(s)["id"].as_str()?.to_owned();
                let ticker = s["qualifiers"]["P249"][0]["datavalue"]["value"]
                    .as_str()
                    .map(str::to_owned);
                Some((exchange, ticker))
            })
            .collect(),
        social: SOCIAL_PROPERTIES
            .iter()
            .flat_map(|(property, platform)| {
                strings(entity, property)
                    .into_iter()
                    .map(move |handle| ((*platform).to_owned(), handle))
            })
            .collect(),
    })
}

/// Etiquetas de varios elementos (`Q…` → etiqueta).
pub fn parse_labels(body: &[u8]) -> Result<Vec<(String, String)>, SourceError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|e| SourceError::Parse(format!("Wikidata: {e}")))?;
    let entities = value["entities"]
        .as_object()
        .ok_or_else(|| SourceError::Parse("Wikidata: respuesta de etiquetas inesperada".into()))?;
    Ok(entities
        .iter()
        .filter_map(|(id, entity)| Some((id.clone(), label(entity, "labels")?)))
        .collect())
}

fn artifact(url: &str, fetched: ghost_net::Fetched) -> ArtifactDraft {
    ArtifactDraft {
        fetched_at: fetched.fetched_at,
        request_summary: format!("GET {url}"),
        media_type: "application/json".into(),
        body: fetched.body,
    }
}

/// Busca el elemento con ese LEI y extrae los datos de la organización `org`.
pub async fn collect(
    net: &Net,
    org: &EntityRef,
    lei: &str,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let statement = format!("haswbstatement:P1278={lei}");
    let url = api_url(&[
        ("action", "query"),
        ("list", "search"),
        ("srsearch", &statement),
        ("srlimit", "3"),
    ])?;
    let fetched = net.fetch(&spec(&url), cancel).await?;
    let found = parse_search(&fetched.body)?;
    let mut artifacts = vec![artifact(&url, fetched)];
    let Some(qid) = found.first().cloned() else {
        return Ok(SourceOutcome {
            source: SOURCE,
            artifacts,
            observations: Vec::new(),
            warnings: Vec::new(),
            notes: vec![format!(
                "Wikidata no tiene ningún elemento con el LEI {lei}."
            )],
        });
    };
    let mut notes = Vec::new();
    if found.len() > 1 {
        notes.push(ghost_core::tr!(
            "Varios elementos de Wikidata con este LEI ({}); se usa {qid}.",
            "Several Wikidata items with this LEI ({}); {qid} is used.",
            found.join(", ")
        ));
    }

    let url = api_url(&[
        ("action", "wbgetentities"),
        ("ids", &qid),
        ("props", "labels|descriptions|claims"),
        ("languages", "es|en"),
    ])?;
    let fetched = net.fetch(&spec(&url), cancel).await?;
    let item = parse_item(&fetched.body, &qid)?;
    artifacts.push(artifact(&url, fetched));

    let mut labels = Vec::new();
    let mut warnings = Vec::new();
    let referenced = item.referenced();
    if !referenced.is_empty() {
        let ids = referenced.join("|");
        let url = api_url(&[
            ("action", "wbgetentities"),
            ("ids", &ids),
            ("props", "labels"),
            ("languages", "es|en"),
        ])?;
        match net.fetch(&spec(&url), cancel).await {
            Ok(fetched) => {
                match parse_labels(&fetched.body) {
                    Ok(found) => labels = found,
                    Err(error) => {
                        warnings.push(ghost_core::tr!("etiquetas: {error}", "labels: {error}"))
                    }
                }
                artifacts.push(artifact(&url, fetched));
            }
            Err(ghost_net::NetError::Cancelled) => {
                return Err(ghost_net::NetError::Cancelled.into());
            }
            Err(error) => warnings.push(ghost_core::tr!("etiquetas: {error}", "labels: {error}")),
        }
    }
    let mut outcome = build_outcome(org, &item, &labels, &ghost_net::now());
    outcome.artifacts = artifacts;
    outcome.warnings.extend(warnings);
    outcome.notes.extend(notes);
    Ok(outcome)
}

/// Observaciones. Todas proceden del artefacto 1 (el elemento); las etiquetas, del 2.
pub fn build_outcome(
    org: &EntityRef,
    item: &Item,
    labels: &[(String, String)],
    observed_at: &str,
) -> SourceOutcome {
    let mut observations = Vec::new();
    let mut notes = Vec::new();
    let label_of = |id: &str| labels.iter().find(|(q, _)| q == id).map(|(_, l)| l.clone());
    let mut add = |subject: &EntityRef,
                   predicate,
                   object,
                   qualifiers: Value,
                   transformations: Vec<&'static str>| {
        observations.push(ObservationDraft {
            subject: subject.clone(),
            predicate,
            object,
            observed_at: observed_at.to_owned(),
            method: "wikidata-api",
            credibility: Credibility::POSSIBLE,
            transformations,
            qualifiers,
            artifact: Some(1),
        });
    };
    let literal = |v: &str| ObservationObject::Literal(v.to_owned());

    add(
        org,
        ITEM,
        literal(&item.qid),
        json!({ "label": item.label }),
        vec![],
    );
    if let Some(description) = &item.description {
        add(org, DESCRIPTION, literal(description), json!({}), vec![]);
    }
    if let Some(inception) = &item.inception {
        add(org, INCEPTION, literal(inception), json!({}), vec![]);
    }
    for website in &item.websites {
        let host = url::Url::parse(website)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned));
        let domain = host.as_deref().map(|h| h.strip_prefix("www.").unwrap_or(h));
        match domain.and_then(|d| EntityRef::domain(d).ok()) {
            Some(domain) => add(
                org,
                WEBSITE,
                ObservationObject::Entity(domain),
                json!({ "url": website }),
                vec!["url-host", "strip-www"],
            ),
            None => notes.push(ghost_core::tr!(
                "Web oficial no reconocida como dominio: {website}",
                "Official website not recognized as a domain: {website}"
            )),
        }
    }
    for (predicate, ids) in [
        (INDUSTRY, &item.industries),
        (COUNTRY_NAME, &item.countries),
        (HEADQUARTERS, &item.headquarters),
    ] {
        for id in ids {
            if let Some(name) = label_of(id) {
                add(
                    org,
                    predicate,
                    literal(&name),
                    json!({ "item": id }),
                    vec![],
                );
            }
        }
    }
    for (exchange, ticker) in &item.listings {
        let name = label_of(exchange).unwrap_or_else(|| exchange.clone());
        let value = match ticker {
            Some(ticker) => format!("{name}: {ticker}"),
            None => name,
        };
        add(
            org,
            LISTING,
            literal(&value),
            json!({ "item": exchange, "ticker": ticker }),
            vec![],
        );
    }
    for (platform, handle) in &item.social {
        add(
            org,
            SOCIAL,
            literal(&format!("{platform}:{handle}")),
            json!({ "platform": platform, "handle": handle }),
            vec![],
        );
    }
    for id in &item.parents {
        if let Some(parent) = label_of(id).and_then(|n| EntityRef::organization(&n).ok()) {
            add(
                org,
                PARENT,
                ObservationObject::Entity(parent),
                json!({ "item": id }),
                vec![],
            );
        }
    }
    for id in item.subsidiaries.iter().take(MAX_SUBSIDIARIES) {
        if let Some(child) = label_of(id).and_then(|n| EntityRef::organization(&n).ok()) {
            add(
                &child,
                PARENT,
                ObservationObject::Entity(org.clone()),
                json!({ "item": id }),
                vec![],
            );
        }
    }
    let warnings = if item.subsidiaries.len() > MAX_SUBSIDIARIES {
        vec![format!(
            "{} filiales en Wikidata; solo se registran las {MAX_SUBSIDIARIES} primeras",
            item.subsidiaries.len()
        )]
    } else {
        Vec::new()
    };
    SourceOutcome {
        source: SOURCE,
        artifacts: Vec::new(),
        observations,
        warnings,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ITEM_JSON: &str = r#"{"entities":{"Q160229":{"id":"Q160229",
      "labels":{"es":{"language":"es","value":"Telefónica"}},
      "descriptions":{"en":{"language":"en","value":"telecommunications company"}},
      "claims":{
        "P856":[{"rank":"normal","mainsnak":{"datavalue":{"value":"https://www.telefonica.com/"}}}],
        "P571":[{"rank":"normal","mainsnak":{"datavalue":{"value":{"time":"+1924-04-19T00:00:00Z","precision":11}}}}],
        "P452":[{"rank":"normal","mainsnak":{"datavalue":{"value":{"id":"Q418"}}}}],
        "P355":[{"rank":"normal","mainsnak":{"datavalue":{"value":{"id":"Q967735"}}}},
                {"rank":"deprecated","mainsnak":{"datavalue":{"value":{"id":"Q1"}}}}],
        "P414":[{"rank":"normal","mainsnak":{"datavalue":{"value":{"id":"Q13677"}}},
                 "qualifiers":{"P249":[{"datavalue":{"value":"TEF"}}]}},
                {"rank":"normal","mainsnak":{"datavalue":{"value":{"id":"Q217475"}}},
                 "qualifiers":{"P582":[{"datavalue":{"value":{"time":"+2020-01-01T00:00:00Z"}}}]}}],
        "P2002":[{"rank":"normal","mainsnak":{"datavalue":{"value":"telefonica"}}}]
      }}}}"#;

    #[test]
    fn parses_item_skipping_deprecated_and_ended() {
        let item = parse_item(ITEM_JSON.as_bytes(), "Q160229").unwrap();
        assert_eq!(item.label.as_deref(), Some("Telefónica"));
        assert_eq!(
            item.description.as_deref(),
            Some("telecommunications company")
        );
        assert_eq!(item.websites, ["https://www.telefonica.com/"]);
        assert_eq!(item.inception.as_deref(), Some("1924-04-19"));
        assert_eq!(item.subsidiaries, ["Q967735"]);
        assert_eq!(
            item.listings,
            [("Q13677".to_owned(), Some("TEF".to_owned()))]
        );
        assert_eq!(item.social, [("x".to_owned(), "telefonica".to_owned())]);
    }

    #[test]
    fn builds_website_domain_listing_and_subsidiaries() {
        let item = parse_item(ITEM_JSON.as_bytes(), "Q160229").unwrap();
        let org = EntityRef::organization("TELEFONICA SA").unwrap();
        let labels = vec![
            ("Q418".to_owned(), "telecomunicaciones".to_owned()),
            ("Q13677".to_owned(), "Bolsa de Madrid".to_owned()),
            ("Q967735".to_owned(), "Telefónica Germany".to_owned()),
        ];
        let out = build_outcome(&org, &item, &labels, "2026-12-01T10:00:00.000Z");
        let find = |code: &str| {
            out.observations
                .iter()
                .filter(|o| o.predicate.as_str() == code)
                .collect::<Vec<_>>()
        };
        assert!(
            matches!(&find("org.website")[0].object, ObservationObject::Entity(d) if d.canonical() == "telefonica.com")
        );
        assert_eq!(
            find("org.listing")[0].object,
            ObservationObject::Literal("Bolsa de Madrid: TEF".into())
        );
        assert_eq!(
            find("org.industry")[0].object,
            ObservationObject::Literal("telecomunicaciones".into())
        );
        assert_eq!(
            find("org.parent")[0].subject.display(),
            "Telefónica Germany"
        );
        assert_eq!(
            find("org.social")[0].object,
            ObservationObject::Literal("x:telefonica".into())
        );
    }

    #[test]
    fn parses_search_results() {
        let body = br#"{"query":{"search":[{"title":"Q160229"},{"title":"Property:P1"}]}}"#;
        assert_eq!(parse_search(body).unwrap(), ["Q160229"]);
    }

    #[test]
    fn dates_follow_precision() {
        assert_eq!(
            date(&json!({"time": "+1924-00-00T00:00:00Z", "precision": 9})).as_deref(),
            Some("1924")
        );
    }
}
