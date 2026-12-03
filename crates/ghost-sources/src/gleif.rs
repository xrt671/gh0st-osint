//! GLEIF: registro mundial de identificadores de entidad jurídica (LEI, ISO 17442).
//!
//! API pública y gratuita (<https://api.gleif.org/api/v1>), sin clave. Da la razón social, el
//! registro mercantil y número de inscripción, las direcciones legal y de sede, el estado y las
//! relaciones de control declaradas: matriz directa, matriz última y filiales directas.
//!
//! Solo datos corporativos: GLEIF no registra personas físicas.

use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net, NetError, RequestSpec};
use serde::Serialize;
use serde_json::{Value, json};

use crate::SourceError;

pub const SOURCE: SourceInfo = SourceInfo {
    id: "gleif",
    name: "GLEIF (registro LEI)",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::A,
    independence_group: "gleif",
    url: "https://api.gleif.org/api/v1",
};

const BASE: &str = "https://api.gleif.org/api/v1/lei-records";
const ACCEPT: &str = "application/vnd.api+json";
/// Filiales directas que se descargan (una página).
pub const MAX_CHILDREN: usize = 100;
/// Resultados de una búsqueda por nombre.
pub const MAX_CANDIDATES: usize = 15;

pub const LEI: Predicate = Predicate::new("org.lei", None);
pub const LEGAL_NAME: Predicate = Predicate::new("org.legal_name", None);
pub const OTHER_NAME: Predicate = Predicate::new("org.other_name", None);
pub const JURISDICTION: Predicate = Predicate::new("org.jurisdiction", None);
pub const LEGAL_FORM: Predicate = Predicate::new("org.legal_form", None);
pub const CATEGORY: Predicate = Predicate::new("org.category", None);
pub const ENTITY_STATUS: Predicate = Predicate::new("org.entity_status", None);
pub const REGISTRATION_STATUS: Predicate = Predicate::new("org.lei_status", None);
/// Número en el registro mercantil (calificador `authority`: código RA de GLEIF).
pub const REGISTERED_AS: Predicate = Predicate::new("org.registered_as", None);
pub const LEGAL_ADDRESS: Predicate = Predicate::new("org.legal_address", None);
pub const HQ_ADDRESS: Predicate = Predicate::new("org.headquarters_address", None);
pub const COUNTRY: Predicate = Predicate::new("org.country", None);
pub const LEI_REGISTERED: Predicate = Predicate::new("org.lei_registered", None);
/// Matriz directa (también la usa Wikidata: convergen).
pub const PARENT: Predicate = Predicate::new("org.parent", Some("subsidiary_of"));
pub const ULTIMATE_PARENT: Predicate =
    Predicate::new("org.ultimate_parent", Some("ultimately_controlled_by"));

/// Dirección postal de la entidad (dato corporativo público).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Address {
    pub lines: Vec<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
}

impl Address {
    pub fn one_line(&self) -> String {
        let mut parts: Vec<String> = self.lines.clone();
        let city = [self.postal_code.as_deref(), self.city.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        if !city.is_empty() {
            parts.push(city);
        }
        if let Some(country) = &self.country {
            parts.push(country.clone());
        }
        parts.join(", ")
    }
}

/// Registro LEI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeiRecord {
    pub lei: String,
    pub legal_name: String,
    pub other_names: Vec<String>,
    pub jurisdiction: Option<String>,
    pub legal_form: Option<String>,
    pub category: Option<String>,
    /// `ACTIVE` o `INACTIVE`.
    pub entity_status: Option<String>,
    /// Estado del LEI: `ISSUED`, `LAPSED`, `RETIRED`…
    pub registration_status: Option<String>,
    pub registered_at: Option<String>,
    pub registered_as: Option<String>,
    pub legal_address: Address,
    pub headquarters_address: Address,
    pub initial_registration: Option<String>,
}

/// `true` si `value` es un LEI válido: 20 caracteres alfanuméricos con dígitos de control
/// ISO 7064 MOD 97-10.
pub fn is_valid_lei(value: &str) -> bool {
    let value = value.trim();
    if value.len() != 20
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
    {
        return false;
    }
    let mut remainder: u32 = 0;
    for c in value.chars() {
        let n = c.to_digit(36).unwrap_or(0);
        remainder = if n >= 10 {
            (remainder * 100 + n) % 97
        } else {
            (remainder * 10 + n) % 97
        };
    }
    remainder == 1
}

fn text(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn address(value: &Value) -> Address {
    Address {
        lines: value["addressLines"]
            .as_array()
            .map(|lines| lines.iter().filter_map(text).collect())
            .unwrap_or_default(),
        city: text(&value["city"]),
        region: text(&value["region"]),
        postal_code: text(&value["postalCode"]),
        country: text(&value["country"]),
    }
}

/// Registro a partir de un recurso `lei-records` de la API.
pub fn parse_record(data: &Value) -> Option<LeiRecord> {
    let attributes = &data["attributes"];
    let entity = &attributes["entity"];
    let lei = text(&attributes["lei"]).or_else(|| text(&data["id"]))?;
    let legal_name = text(&entity["legalName"]["name"])?;
    let mut other_names: Vec<String> = ["otherNames", "transliteratedOtherNames"]
        .iter()
        .flat_map(|k| entity[*k].as_array().cloned().unwrap_or_default())
        .filter_map(|n| text(&n["name"]))
        .filter(|n| n != &legal_name)
        .collect();
    other_names.dedup();
    let registration = &attributes["registration"];
    Some(LeiRecord {
        lei,
        legal_name,
        other_names,
        jurisdiction: text(&entity["jurisdiction"]),
        legal_form: text(&entity["legalForm"]["other"])
            .or_else(|| text(&entity["legalForm"]["id"])),
        category: text(&entity["category"]),
        entity_status: text(&entity["status"]),
        registration_status: text(&registration["status"]),
        registered_at: text(&entity["registeredAt"]["id"])
            .or_else(|| text(&entity["registeredAt"]["other"])),
        registered_as: text(&entity["registeredAs"]),
        legal_address: address(&entity["legalAddress"]),
        headquarters_address: address(&entity["headquartersAddress"]),
        initial_registration: text(&registration["initialRegistrationDate"]),
    })
}

/// Respuesta con un único registro (`{"data": {...}}`).
pub fn parse_single(body: &[u8]) -> Result<LeiRecord, SourceError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|e| SourceError::Parse(format!("GLEIF: {e}")))?;
    parse_record(&value["data"])
        .ok_or_else(|| SourceError::Parse("GLEIF: registro sin LEI o sin nombre".into()))
}

/// Respuesta con una lista (`{"data": [...], "meta": {"pagination": {"total": n}}}`).
pub fn parse_list(body: &[u8]) -> Result<(Vec<LeiRecord>, u64), SourceError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|e| SourceError::Parse(format!("GLEIF: {e}")))?;
    let records: Vec<LeiRecord> = value["data"]
        .as_array()
        .ok_or_else(|| SourceError::Parse("GLEIF: se esperaba una lista".into()))?
        .iter()
        .filter_map(parse_record)
        .collect();
    let total = value["meta"]["pagination"]["total"]
        .as_u64()
        .unwrap_or(records.len() as u64);
    Ok((records, total))
}

fn spec(url: &str) -> RequestSpec<'_> {
    RequestSpec {
        accept: ACCEPT,
        timeout: Duration::from_secs(30),
        // Límite público de la API: 60 peticiones por minuto.
        min_interval: Duration::from_millis(1_000),
        ..RequestSpec::get("gleif", url)
    }
}

/// Busca candidatos por nombre (texto libre) o por LEI. No guarda nada: solo sirve para que el
/// analista elija la entidad correcta.
pub async fn search(
    net: &Net,
    query: &str,
    cancel: &CancellationToken,
) -> Result<Vec<LeiRecord>, SourceError> {
    let query = query.trim();
    if is_valid_lei(query) {
        return match net.fetch(&spec(&format!("{BASE}/{query}")), cancel).await {
            Ok(fetched) => Ok(vec![parse_single(&fetched.body)?]),
            Err(NetError::Http { status: 404 }) => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        };
    }
    let url = url::Url::parse_with_params(
        BASE,
        &[
            ("filter[fulltext]", query),
            ("page[size]", &MAX_CANDIDATES.to_string()),
        ],
    )
    .map_err(|e| SourceError::Parse(e.to_string()))?;
    let fetched = net.fetch(&spec(url.as_str()), cancel).await?;
    Ok(parse_list(&fetched.body)?.0)
}

fn artifact(url: &str, fetched: ghost_net::Fetched) -> ArtifactDraft {
    ArtifactDraft {
        fetched_at: fetched.fetched_at,
        request_summary: format!("GET {url}"),
        media_type: "application/vnd.api+json".into(),
        body: fetched.body,
    }
}

/// Descarga un recurso opcional: `None` si GLEIF responde 404 (no existe esa relación).
async fn optional(
    net: &Net,
    url: &str,
    cancel: &CancellationToken,
) -> Result<Option<ghost_net::Fetched>, NetError> {
    match net.fetch(&spec(url), cancel).await {
        Ok(fetched) => Ok(Some(fetched)),
        Err(NetError::Http { status: 404 }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Lo descargado para una entidad.
#[derive(Debug, Default)]
pub struct Collected {
    pub record: LeiRecord,
    pub parent: Option<LeiRecord>,
    pub ultimate_parent: Option<LeiRecord>,
    pub children: Vec<LeiRecord>,
    pub children_total: u64,
}

pub async fn collect(
    net: &Net,
    lei: &str,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let mut artifacts = Vec::new();
    let mut warnings = Vec::new();
    let url = format!("{BASE}/{lei}");
    let fetched = match net.fetch(&spec(&url), cancel).await {
        Err(NetError::Http { status: 404 }) => {
            return Err(SourceError::Unsupported(ghost_core::tr!(
                "GLEIF no tiene el LEI {lei}",
                "GLEIF does not have LEI {lei}"
            )));
        }
        other => other?,
    };
    let record = parse_single(&fetched.body)?;
    artifacts.push(artifact(&url, fetched));
    let mut collected = Collected {
        record,
        ..Collected::default()
    };

    let parent_url = format!("{BASE}/{lei}/direct-parent");
    match optional(net, &parent_url, cancel).await {
        Ok(Some(fetched)) => {
            match parse_single(&fetched.body) {
                Ok(parent) => collected.parent = Some(parent),
                Err(error) => warnings.push(ghost_core::tr!(
                    "matriz directa: {error}",
                    "direct parent: {error}"
                )),
            }
            artifacts.push(artifact(&parent_url, fetched));
        }
        Ok(None) => {}
        Err(NetError::Cancelled) => return Err(NetError::Cancelled.into()),
        Err(error) => warnings.push(ghost_core::tr!(
            "matriz directa: {error}",
            "direct parent: {error}"
        )),
    }
    let ultimate_url = format!("{BASE}/{lei}/ultimate-parent");
    match optional(net, &ultimate_url, cancel).await {
        Ok(Some(fetched)) => {
            match parse_single(&fetched.body) {
                Ok(parent) => collected.ultimate_parent = Some(parent),
                Err(error) => warnings.push(ghost_core::tr!(
                    "matriz última: {error}",
                    "ultimate parent: {error}"
                )),
            }
            artifacts.push(artifact(&ultimate_url, fetched));
        }
        Ok(None) => {}
        Err(NetError::Cancelled) => return Err(NetError::Cancelled.into()),
        Err(error) => warnings.push(ghost_core::tr!(
            "matriz última: {error}",
            "ultimate parent: {error}"
        )),
    }
    let children_url = format!("{BASE}/{lei}/direct-children?page%5Bsize%5D={MAX_CHILDREN}");
    match optional(net, &children_url, cancel).await {
        Ok(Some(fetched)) => {
            match parse_list(&fetched.body) {
                Ok((children, total)) => {
                    collected.children = children;
                    collected.children_total = total;
                }
                Err(error) => warnings.push(ghost_core::tr!(
                    "filiales: {error}",
                    "subsidiaries: {error}"
                )),
            }
            artifacts.push(artifact(&children_url, fetched));
        }
        Ok(None) => {}
        Err(NetError::Cancelled) => return Err(NetError::Cancelled.into()),
        Err(error) => warnings.push(ghost_core::tr!(
            "filiales: {error}",
            "subsidiaries: {error}"
        )),
    }

    let mut outcome = build_outcome(&collected, &ghost_net::now());
    // Índices: 0 = registro; el resto, en orden de descarga.
    outcome.artifacts = artifacts;
    outcome.warnings.extend(warnings);
    Ok(outcome)
}

/// Observaciones a partir de lo descargado. Las del registro apuntan al artefacto 0; las de
/// matrices y filiales, al primero también (el registro las enlaza) salvo que se sepa cuál.
pub fn build_outcome(collected: &Collected, observed_at: &str) -> SourceOutcome {
    let mut observations = Vec::new();
    let mut notes = Vec::new();
    let mut warnings = Vec::new();
    let Ok(org) = EntityRef::organization(&collected.record.legal_name) else {
        return SourceOutcome {
            source: SOURCE,
            artifacts: Vec::new(),
            observations,
            warnings: vec!["registro sin nombre legal".into()],
            notes,
        };
    };
    let mut add = |subject: &EntityRef, predicate, object, qualifiers: Value, artifact: usize| {
        observations.push(ObservationDraft {
            subject: subject.clone(),
            predicate,
            object,
            observed_at: observed_at.to_owned(),
            method: "gleif-api",
            credibility: Credibility::PROBABLE,
            transformations: vec![],
            qualifiers,
            artifact: Some(artifact),
        });
    };
    let literal = |v: &str| ObservationObject::Literal(v.to_owned());

    let r = &collected.record;
    add(&org, LEI, literal(&r.lei), json!({}), 0);
    add(&org, LEGAL_NAME, literal(&r.legal_name), json!({}), 0);
    for name in &r.other_names {
        add(&org, OTHER_NAME, literal(name), json!({}), 0);
    }
    let optional = [
        (JURISDICTION, &r.jurisdiction),
        (LEGAL_FORM, &r.legal_form),
        (CATEGORY, &r.category),
        (ENTITY_STATUS, &r.entity_status),
        (REGISTRATION_STATUS, &r.registration_status),
        (LEI_REGISTERED, &r.initial_registration),
        (COUNTRY, &r.legal_address.country),
    ];
    for (predicate, value) in optional {
        if let Some(value) = value {
            add(&org, predicate, literal(value), json!({}), 0);
        }
    }
    if let Some(number) = &r.registered_as {
        add(
            &org,
            REGISTERED_AS,
            literal(number),
            json!({ "authority": r.registered_at }),
            0,
        );
    }
    for (predicate, address) in [
        (LEGAL_ADDRESS, &r.legal_address),
        (HQ_ADDRESS, &r.headquarters_address),
    ] {
        let line = address.one_line();
        if !line.is_empty() {
            add(
                &org,
                predicate,
                literal(&line),
                json!({ "address": address }),
                0,
            );
        }
    }

    // Matrices: también se registra su LEI, para poder investigarlas después.
    let related = |record: &LeiRecord| EntityRef::organization(&record.legal_name).ok();
    for (predicate, parent) in [
        (PARENT, &collected.parent),
        (ULTIMATE_PARENT, &collected.ultimate_parent),
    ] {
        let Some(parent) = parent else { continue };
        let Some(entity) = related(parent) else {
            continue;
        };
        add(
            &org,
            predicate,
            ObservationObject::Entity(entity.clone()),
            json!({ "lei": parent.lei }),
            0,
        );
        add(&entity, LEI, literal(&parent.lei), json!({}), 0);
        if let Some(country) = &parent.legal_address.country {
            add(&entity, COUNTRY, literal(country), json!({}), 0);
        }
    }
    for child in &collected.children {
        let Some(entity) = related(child) else {
            continue;
        };
        add(
            &entity,
            PARENT,
            ObservationObject::Entity(org.clone()),
            json!({ "lei": child.lei }),
            0,
        );
        add(&entity, LEI, literal(&child.lei), json!({}), 0);
        if let Some(country) = &child.legal_address.country {
            add(&entity, COUNTRY, literal(country), json!({}), 0);
        }
    }
    if collected.children_total > collected.children.len() as u64 {
        warnings.push(ghost_core::tr!(
            "{} filiales directas; solo se han descargado las {} primeras",
            "{} direct subsidiaries; only the first {} were downloaded",
            collected.children_total,
            collected.children.len()
        ));
    }
    if collected.parent.is_none() {
        notes.push(ghost_core::tr!("GLEIF no declara matriz directa (puede ser la cabecera del grupo o una excepción de declaración).", "GLEIF declares no direct parent (it may be the head of the group or a reporting exception)."));
    }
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

    const RECORD: &str = r#"{"data":{"type":"lei-records","id":"549300EEJH4FEPDBBR25","attributes":{
        "lei":"549300EEJH4FEPDBBR25",
        "entity":{"legalName":{"name":"TELEFONICA SA","language":"es"},
          "otherNames":[{"name":"Telefónica, S.A.","type":"ALTERNATIVE_LANGUAGE_LEGAL_NAME"}],
          "transliteratedOtherNames":[],
          "legalAddress":{"addressLines":["RONDA DE LA COMUNICACION S/N"],"city":"MADRID","region":"ES-M","country":"ES","postalCode":"28050"},
          "headquartersAddress":{"addressLines":["RONDA DE LA COMUNICACION S/N"],"city":"MADRID","country":"ES","postalCode":"28050"},
          "registeredAt":{"id":"RA000535","other":null},"registeredAs":"A28015865","jurisdiction":"ES",
          "category":"GENERAL","legalForm":{"id":"A0TY","other":null},"status":"ACTIVE"},
        "registration":{"initialRegistrationDate":"2013-06-05T00:00:00Z","status":"ISSUED"}}}}"#;

    #[test]
    fn validates_lei_check_digits() {
        assert!(is_valid_lei("549300EEJH4FEPDBBR25"));
        assert!(is_valid_lei("5493001KJTIIGC8Y1R12"));
        assert!(!is_valid_lei("549300EEJH4FEPDBBR26"));
        assert!(!is_valid_lei("549300eejh4fepdbbr25"));
        assert!(!is_valid_lei("Telefonica"));
    }

    #[test]
    fn parses_record_and_builds_hierarchy() {
        let record = parse_single(RECORD.as_bytes()).unwrap();
        assert_eq!(record.legal_name, "TELEFONICA SA");
        assert_eq!(record.other_names, ["Telefónica, S.A."]);
        assert_eq!(record.registered_as.as_deref(), Some("A28015865"));
        assert_eq!(
            record.legal_address.one_line(),
            "RONDA DE LA COMUNICACION S/N, 28050 MADRID, ES"
        );

        let child = LeiRecord {
            lei: "549300MT8R722T08SG41".into(),
            legal_name: "ACENS TECHNOLOGIES SL".into(),
            ..LeiRecord::default()
        };
        let collected = Collected {
            record,
            children: vec![child],
            children_total: 31,
            ..Collected::default()
        };
        let out = build_outcome(&collected, "2026-12-01T10:00:00.000Z");
        let find = |code: &str| {
            out.observations
                .iter()
                .filter(|o| o.predicate.as_str() == code)
                .collect::<Vec<_>>()
        };
        assert_eq!(find("org.lei").len(), 2);
        let parent = &find("org.parent")[0];
        assert_eq!(parent.subject.display(), "ACENS TECHNOLOGIES SL");
        assert!(
            matches!(&parent.object, ObservationObject::Entity(e) if e.display() == "TELEFONICA SA")
        );
        assert_eq!(find("org.registered_as").len(), 1);
        assert_eq!(out.warnings.len(), 1);
        assert_eq!(out.notes.len(), 1);
    }

    #[test]
    fn parses_lists_with_total() {
        let body = format!(
            r#"{{"meta":{{"pagination":{{"total":82}}}},"data":[{}]}}"#,
            &RECORD[8..RECORD.len() - 1]
        );
        let (records, total) = parse_list(body.as_bytes()).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(total, 82);
    }
}
