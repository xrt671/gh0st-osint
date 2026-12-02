//! Motor de inferencia (docs/modules/inference.md).
//!
//! Reglas deterministas sobre el grafo de la investigación. Cada regla deduce una relación a
//! partir de premisas (relaciones u observaciones) y la guarda con estado `inferred`, el
//! identificador de la regla y sus derivaciones, para poder explicarla:
//!
//! - confianza de una derivación = peso de la regla × mínimo de la confianza de sus premisas;
//! - confianza de la relación = la de su mejor derivación (no se combinan: varias derivaciones
//!   pueden compartir premisas);
//! - una inferencia nunca pasa sola a verificada: solo el analista cambia su estado.
//!
//! El motor recalcula todo en cada pasada (tras cada recolección y cada decisión del analista):
//! las inferencias que ya no se deducen se retiran, salvo las que el analista ha verificado,
//! disputado o refutado, que conservan su decisión.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ghost_core::ActivityAction;
use ghost_core::entity::registrable_domain;
use ghost_core::provenance::{
    Credibility, RelationshipStatus, Reliability, observation_confidence,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::activity::{self, Actor, NewActivity};
use crate::error::{Result, StoreError};
use crate::file::InvestigationFile;
use crate::time_fmt;
use crate::views::EntitySummary;

/// Derivaciones que se guardan por relación (las de más confianza).
const MAX_DERIVATIONS: usize = 10;
/// Un certificado con más dominios que estos es compartido (CDN, alojamiento): su organización
/// no controla todos los dominios que cubre.
const MAX_SHARED_CERT_DOMAINS: usize = 20;
/// Grupos de organizaciones con el mismo nombre normalizado más grandes que esto se ignoran
/// (nombres genéricos).
const MAX_SAME_NAME_GROUP: usize = 10;
/// Longitud máxima del motivo de una decisión del analista.
pub const MAX_REASON_CHARS: usize = 1000;

/// Regla de inferencia.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    /// Identificador estable (se guarda en `relationship.rule_id`).
    pub id: &'static str,
    /// Tipo de relación que produce.
    pub produces: &'static str,
    /// Validez de la regla: cuánto se cree la conclusión si las premisas son ciertas.
    pub weight: f64,
}

pub const ORG_ALIAS_NAME: Rule = Rule {
    id: "org.alias_name",
    produces: "same_as",
    weight: 0.85,
};
pub const ORG_SIMILAR_NAME: Rule = Rule {
    id: "org.similar_name",
    produces: "same_as",
    weight: 0.6,
};
pub const ORG_SHARED_NAME: Rule = Rule {
    id: "org.shared_name",
    produces: "shares_name_with",
    weight: 0.6,
};
pub const DOMAIN_OFFICIAL_WEBSITE: Rule = Rule {
    id: "domain.official_website",
    produces: "controlled_by",
    weight: 0.9,
};
pub const DOMAIN_CERTIFICATE_SUBJECT: Rule = Rule {
    id: "domain.certificate_subject",
    produces: "controlled_by",
    weight: 0.75,
};
pub const DOMAIN_GROUP_ASSET: Rule = Rule {
    id: "domain.group_asset",
    produces: "group_asset_of",
    weight: 0.85,
};

/// Catálogo de reglas, en el orden en que se evalúan.
pub const RULES: [Rule; 6] = [
    ORG_ALIAS_NAME,
    ORG_SIMILAR_NAME,
    ORG_SHARED_NAME,
    DOMAIN_OFFICIAL_WEBSITE,
    DOMAIN_CERTIFICATE_SUBJECT,
    DOMAIN_GROUP_ASSET,
];

/// Resultado de una pasada del motor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InferenceStats {
    /// Relaciones inferidas nuevas.
    pub added: u32,
    /// Relaciones inferidas retiradas porque sus premisas ya no se sostienen.
    pub removed: u32,
    /// Relaciones producidas por reglas tras la pasada (incluidas las decididas por el analista).
    pub total: u32,
}

/// Decisión del analista sobre una relación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum AnalystDecision {
    Verified,
    Disputed,
    Refuted,
    /// Devuelve la relación al cálculo automático (observada, corroborada o inferida).
    Automatic,
}

// ── Vistas ──────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct RuleSummary {
    pub id: String,
    pub produces: String,
    pub weight: f64,
    /// Relaciones de la investigación cuya mejor derivación es de esta regla.
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InferenceItem {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub confidence: f64,
    pub rule_id: String,
    pub derivations: u32,
    pub from: EntitySummary,
    pub to: EntitySummary,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InferenceOverview {
    pub rules: Vec<RuleSummary>,
    pub items: Vec<InferenceItem>,
    pub truncated: bool,
}

/// Una premisa de una derivación, legible.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PremiseView {
    pub relationship_id: Option<String>,
    pub observation_id: Option<String>,
    pub subject: String,
    pub subject_id: String,
    /// Tipo de relación (premisa relación) o predicado (premisa observación).
    pub predicate: String,
    pub object: String,
    pub object_id: Option<String>,
    /// Estado de la relación premisa.
    pub status: Option<String>,
    pub confidence: f64,
    /// Fuente de la observación premisa.
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct DerivationView {
    pub rule_id: String,
    /// Peso de la regla.
    pub weight: f64,
    pub confidence: f64,
    pub computed_at: String,
    pub premises: Vec<PremiseView>,
}

/// Observación que sostiene una relación observada.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct SupportView {
    pub observation_id: String,
    pub predicate: String,
    pub source: Option<String>,
    pub reliability: Option<String>,
    pub credibility: u8,
    pub observed_at: String,
    pub method: String,
    pub artifact_id: Option<String>,
}

/// Por qué existe una relación: sus observaciones (hecho) o sus derivaciones (inferencia).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct RelationshipExplanation {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub confidence: f64,
    pub rule_id: Option<String>,
    pub from: EntitySummary,
    pub to: EntitySummary,
    pub first_seen: String,
    pub last_seen: String,
    pub observations: Vec<SupportView>,
    pub derivations: Vec<DerivationView>,
}

// ── Motor ───────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Edge {
    id: String,
    from: String,
    to: String,
    kind: String,
    confidence: f64,
    first_seen: String,
    last_seen: String,
}

#[derive(Debug, Clone)]
enum Premise {
    Relationship(String),
    Observation(String),
}

#[derive(Debug, Clone)]
struct Derivation {
    from: String,
    to: String,
    rule: Rule,
    confidence: f64,
    premises: Vec<Premise>,
    first_seen: String,
    last_seen: String,
}

impl Derivation {
    /// Fechas: la conclusión es posible desde que existen todas sus premisas y no es más
    /// reciente que la más antigua de ellas.
    fn new(from: &str, to: &str, rule: Rule, support: &[(&Premise, f64, &str, &str)]) -> Self {
        let confidence = support.iter().map(|s| s.1).fold(1.0_f64, f64::min) * rule.weight;
        let first_seen = support
            .iter()
            .map(|s| s.2)
            .max()
            .unwrap_or_default()
            .to_owned();
        let last_seen = support.iter().map(|s| s.3).min().unwrap_or_default();
        let last_seen = last_seen.max(first_seen.as_str()).to_owned();
        Self {
            from: from.to_owned(),
            to: to.to_owned(),
            rule,
            confidence: confidence.clamp(0.0, 1.0),
            premises: support.iter().map(|s| s.0.clone()).collect(),
            first_seen,
            last_seen,
        }
    }
}

#[derive(Debug, Clone)]
struct Entity {
    kind: String,
    canonical: String,
}

/// Observación de una organización usada como premisa.
#[derive(Debug, Clone)]
struct Mention {
    premise: Premise,
    confidence: f64,
    observed_at: String,
}

/// Datos del grafo que leen las reglas.
struct Snapshot {
    entities: HashMap<String, Entity>,
    domains: HashMap<String, String>,
    /// Relaciones observadas, corroboradas o verificadas (no inferidas).
    edges: Vec<Edge>,
    /// Mejor observación que menciona cada organización.
    org_mentions: HashMap<String, Mention>,
    /// `org.other_name`: (organización, nombre, observación).
    other_names: Vec<(String, String, Mention)>,
    /// LEIs registrados por organización.
    leis: HashMap<String, BTreeSet<String>>,
}

fn confidence_of(reliability: &str, credibility: u8) -> f64 {
    observation_confidence(
        Reliability::parse(reliability).unwrap_or(Reliability::F),
        Credibility::try_from(credibility).unwrap_or(Credibility::POSSIBLE),
    )
}

/// Confianza de una relación como premisa: la verificada por el analista vale 1.
fn premise_confidence(status: &str, confidence: f64) -> f64 {
    if status == RelationshipStatus::AnalystVerified.as_str() {
        1.0
    } else {
        confidence
    }
}

fn load(tx: &Transaction<'_>) -> Result<Snapshot> {
    let mut entities = HashMap::new();
    let mut domains = HashMap::new();
    let mut stmt = tx.prepare(
        "SELECT id, kind, canonical_value FROM entity WHERE kind IN ('organization', 'domain')",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (id, kind, canonical) = row?;
        if kind == "domain" {
            domains.insert(canonical.clone(), id.clone());
        }
        entities.insert(id, Entity { kind, canonical });
    }
    drop(stmt);

    let mut stmt = tx.prepare(
        "SELECT id, from_id, to_id, kind, status, confidence, first_seen, last_seen
         FROM relationship
         WHERE rule_id IS NULL AND status IN ('observed', 'corroborated', 'analyst_verified')",
    )?;
    let edges = stmt
        .query_map([], |r| {
            let status: String = r.get(4)?;
            Ok(Edge {
                id: r.get(0)?,
                from: r.get(1)?,
                to: r.get(2)?,
                kind: r.get(3)?,
                confidence: premise_confidence(&status, r.get(5)?),
                first_seen: r.get(6)?,
                last_seen: r.get(7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);

    let mut org_mentions: HashMap<String, Mention> = HashMap::new();
    let mut stmt = tx.prepare(
        "SELECT m.entity_id, o.id, coalesce(s.reliability, 'F'), o.credibility, o.observed_at
         FROM (SELECT id AS observation_id, subject_id AS entity_id FROM observation
               UNION ALL
               SELECT id, object_id FROM observation WHERE object_id IS NOT NULL) m
         JOIN entity e ON e.id = m.entity_id AND e.kind = 'organization'
         JOIN observation o ON o.id = m.observation_id
         LEFT JOIN source s ON s.id = o.source_id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, u8>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    for row in rows {
        let (entity, observation, reliability, credibility, observed_at) = row?;
        let confidence = confidence_of(&reliability, credibility);
        let better = org_mentions.get(&entity).is_none_or(|m| {
            confidence > m.confidence || (confidence == m.confidence && observed_at > m.observed_at)
        });
        if better {
            org_mentions.insert(
                entity,
                Mention {
                    premise: Premise::Observation(observation),
                    confidence,
                    observed_at,
                },
            );
        }
    }
    drop(stmt);

    let mut other_names = Vec::new();
    let mut leis: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut stmt = tx.prepare(
        "SELECT o.subject_id, o.predicate, o.object_value, o.id, coalesce(s.reliability, 'F'),
                o.credibility, o.observed_at
         FROM observation o
         LEFT JOIN source s ON s.id = o.source_id
         WHERE o.predicate IN ('org.other_name', 'org.lei') AND o.object_value IS NOT NULL",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, u8>(5)?,
            r.get::<_, String>(6)?,
        ))
    })?;
    for row in rows {
        let (subject, predicate, value, observation, reliability, credibility, observed_at) = row?;
        if predicate == "org.lei" {
            leis.entry(subject)
                .or_default()
                .insert(value.to_ascii_uppercase());
        } else {
            other_names.push((
                subject,
                value,
                Mention {
                    premise: Premise::Observation(observation),
                    confidence: confidence_of(&reliability, credibility),
                    observed_at,
                },
            ));
        }
    }
    drop(stmt);

    Ok(Snapshot {
        entities,
        domains,
        edges,
        org_mentions,
        other_names,
        leis,
    })
}

impl Snapshot {
    fn is_kind(&self, id: &str, kind: &str) -> bool {
        self.entities.get(id).is_some_and(|e| e.kind == kind)
    }

    /// Dos organizaciones con LEIs distintos son entidades jurídicas distintas.
    fn distinct_legal_entities(&self, a: &str, b: &str) -> bool {
        match (self.leis.get(a), self.leis.get(b)) {
            (Some(a), Some(b)) => a.is_disjoint(b),
            _ => false,
        }
    }

    /// El dominio registrable del dominio `id`, si es otra entidad de la investigación; si no,
    /// el propio dominio. Las conclusiones sobre control se expresan sobre el registrable.
    fn registrable_of<'a>(&'a self, id: &'a str) -> &'a str {
        self.entities
            .get(id)
            .and_then(|e| registrable_domain(&e.canonical))
            .and_then(|registrable| self.domains.get(&registrable))
            .map_or(id, String::as_str)
    }
}

fn edge_support(edge: &Edge) -> (Premise, f64, &str, &str) {
    (
        Premise::Relationship(edge.id.clone()),
        edge.confidence,
        edge.first_seen.as_str(),
        edge.last_seen.as_str(),
    )
}

/// Ordena el par para que una relación simétrica (`same_as`, `shares_name_with`) se guarde una
/// sola vez.
fn ordered<'a>(snapshot: &Snapshot, a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    let key = |id: &str| snapshot.entities.get(id).map(|e| e.canonical.clone());
    if (key(a), a) <= (key(b), b) {
        (a, b)
    } else {
        (b, a)
    }
}

fn same_as(
    snapshot: &Snapshot,
    a: &str,
    b: &str,
    rule: Rule,
    pa: &Mention,
    pb: &Mention,
) -> Derivation {
    let (from, to) = ordered(snapshot, a, b);
    Derivation::new(
        from,
        to,
        rule,
        &[
            (&pa.premise, pa.confidence, &pa.observed_at, &pa.observed_at),
            (&pb.premise, pb.confidence, &pb.observed_at, &pb.observed_at),
        ],
    )
}

/// `org.alias_name`: una fuente registra como otro nombre de A el nombre de B.
fn rule_alias_name(snapshot: &Snapshot) -> Vec<Derivation> {
    let mut by_key: HashMap<String, Vec<&str>> = HashMap::new();
    for (id, entity) in &snapshot.entities {
        if entity.kind == "organization"
            && let Some(name) = org_name(&entity.canonical)
        {
            by_key.entry(name.key).or_default().push(id);
        }
    }
    let mut out = Vec::new();
    for (org, name, mention) in &snapshot.other_names {
        let Some(OrgName { key, .. }) = org_name(name) else {
            continue;
        };
        for other in by_key.get(&key).into_iter().flatten() {
            if *other == org.as_str() || snapshot.distinct_legal_entities(org, other) {
                continue;
            }
            let Some(other_mention) = snapshot.org_mentions.get(*other) else {
                continue;
            };
            out.push(same_as(
                snapshot,
                org,
                other,
                ORG_ALIAS_NAME,
                mention,
                other_mention,
            ));
        }
    }
    out
}

/// `org.similar_name` y `org.shared_name`: mismo nombre una vez quitadas la forma jurídica, la
/// puntuación y los acentos. Con el mismo tipo de sociedad es la misma organización; con formas
/// jurídicas o LEIs distintos son sociedades distintas que comparten nombre (p. ej. filiales de
/// un grupo en varios países).
fn rule_similar_name(snapshot: &Snapshot) -> Vec<Derivation> {
    let mut by_key: BTreeMap<String, Vec<(&str, OrgName)>> = BTreeMap::new();
    for (id, entity) in &snapshot.entities {
        if entity.kind == "organization"
            && let Some(name) = org_name(&entity.canonical)
        {
            by_key.entry(name.key.clone()).or_default().push((id, name));
        }
    }
    let mut out = Vec::new();
    for group in by_key
        .values()
        .filter(|g| (2..=MAX_SAME_NAME_GROUP).contains(&g.len()))
    {
        for (i, (a, name_a)) in group.iter().enumerate() {
            for (b, name_b) in &group[i + 1..] {
                let (Some(ma), Some(mb)) =
                    (snapshot.org_mentions.get(*a), snapshot.org_mentions.get(*b))
                else {
                    continue;
                };
                let rule = if !snapshot.distinct_legal_entities(a, b) && name_a.compatible(name_b) {
                    ORG_SIMILAR_NAME
                } else {
                    ORG_SHARED_NAME
                };
                out.push(same_as(snapshot, a, b, rule, ma, mb));
            }
        }
    }
    out
}

/// `domain.official_website`: la web oficial de una organización es un dominio que controla.
fn rule_official_website(snapshot: &Snapshot) -> Vec<Derivation> {
    snapshot
        .edges
        .iter()
        .filter(|e| e.kind == "official_website" && snapshot.is_kind(&e.to, "domain"))
        .map(|e| {
            let domain = snapshot.registrable_of(&e.to);
            let (p, c, f, l) = edge_support(e);
            Derivation::new(domain, &e.from, DOMAIN_OFFICIAL_WEBSITE, &[(&p, c, f, l)])
        })
        .collect()
}

/// `domain.certificate_subject`: un certificado validado a nombre de una organización (OV/EV)
/// cubre el dominio. Se ignoran los certificados compartidos por muchos dominios.
fn rule_certificate_subject(snapshot: &Snapshot) -> Vec<Derivation> {
    let mut covers: HashMap<&str, Vec<&Edge>> = HashMap::new();
    let mut subjects: HashMap<&str, Vec<&Edge>> = HashMap::new();
    for edge in &snapshot.edges {
        match edge.kind.as_str() {
            "covers" | "covers_wildcard" if snapshot.is_kind(&edge.to, "domain") => {
                covers.entry(edge.from.as_str()).or_default().push(edge);
            }
            "issued_to" if snapshot.is_kind(&edge.to, "organization") => {
                subjects.entry(edge.from.as_str()).or_default().push(edge);
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (certificate, orgs) in &subjects {
        let Some(domains) = covers.get(certificate) else {
            continue;
        };
        let distinct: BTreeSet<&str> = domains
            .iter()
            .map(|e| snapshot.registrable_of(&e.to))
            .collect();
        if distinct.len() > MAX_SHARED_CERT_DOMAINS {
            continue;
        }
        for cover in domains {
            let domain = snapshot.registrable_of(&cover.to);
            let (pc, cc, fc, lc) = edge_support(cover);
            for subject in orgs {
                let (ps, cs, fs, ls) = edge_support(subject);
                out.push(Derivation::new(
                    domain,
                    &subject.to,
                    DOMAIN_CERTIFICATE_SUBJECT,
                    &[(&pc, cc, fc, lc), (&ps, cs, fs, ls)],
                ));
            }
        }
    }
    out
}

/// `domain.group_asset`: un dominio que controla una filial es un activo de su matriz.
fn rule_group_asset(snapshot: &Snapshot, controlled: &[Edge]) -> Vec<Derivation> {
    let mut parents: HashMap<&str, Vec<&Edge>> = HashMap::new();
    for edge in &snapshot.edges {
        if matches!(
            edge.kind.as_str(),
            "subsidiary_of" | "ultimately_controlled_by"
        ) && snapshot.is_kind(&edge.to, "organization")
        {
            parents.entry(edge.from.as_str()).or_default().push(edge);
        }
    }
    let direct: BTreeSet<(&str, &str)> = controlled
        .iter()
        .map(|e| (e.from.as_str(), e.to.as_str()))
        .collect();
    let mut out = Vec::new();
    for control in controlled {
        for parent in parents.get(control.to.as_str()).into_iter().flatten() {
            if parent.to == control.to
                || direct.contains(&(control.from.as_str(), parent.to.as_str()))
            {
                continue;
            }
            let (pc, cc, fc, lc) = edge_support(control);
            let (pp, cp, fp, lp) = edge_support(parent);
            out.push(Derivation::new(
                &control.from,
                &parent.to,
                DOMAIN_GROUP_ASSET,
                &[(&pc, cc, fc, lc), (&pp, cp, fp, lp)],
            ));
        }
    }
    out
}

/// Nombre de organización normalizado para compararlo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgName {
    /// Minúsculas, sin acentos, puntuación ni forma jurídica final (`telefonica`).
    pub key: String,
    /// Formas jurídicas quitadas, normalizadas (`sa`, `ltd`, `pte`…).
    pub forms: BTreeSet<&'static str>,
}

impl OrgName {
    /// Mismo tipo de sociedad: las mismas formas jurídicas, o una de las dos sin forma (un
    /// nombre comercial como «Telefónica» frente a «Telefónica, S.A.»).
    fn compatible(&self, other: &Self) -> bool {
        self.forms.is_empty() || other.forms.is_empty() || self.forms == other.forms
    }
}

/// Forma jurídica final → forma normalizada (`Some(None)`: se quita sin contar como forma).
fn legal_form(token: &str) -> Option<Option<&'static str>> {
    const FORMS: &[(&str, &str)] = &[
        ("ab", "ab"),
        ("ag", "ag"),
        ("aps", "aps"),
        ("as", "as"),
        ("asa", "asa"),
        ("bhd", "bhd"),
        ("bv", "bv"),
        ("co", "co"),
        ("company", "co"),
        ("corp", "corp"),
        ("corporation", "corp"),
        ("cv", "cv"),
        ("gmbh", "gmbh"),
        ("inc", "inc"),
        ("incorporated", "inc"),
        ("kg", "kg"),
        ("kgaa", "kgaa"),
        ("kk", "kk"),
        ("limited", "ltd"),
        ("llc", "llc"),
        ("llp", "llp"),
        ("lp", "lp"),
        ("ltd", "ltd"),
        ("ltda", "ltda"),
        ("nv", "nv"),
        ("oy", "oy"),
        ("oyj", "oyj"),
        ("plc", "plc"),
        ("pte", "pte"),
        ("pty", "pty"),
        ("sa", "sa"),
        ("sae", "sa"),
        ("sarl", "sarl"),
        ("sas", "sas"),
        ("sau", "sa"),
        ("se", "se"),
        ("sl", "sl"),
        ("sll", "sl"),
        ("slu", "sl"),
        ("spa", "spa"),
        ("srl", "srl"),
    ];
    if matches!(token, "de" | "the") {
        return Some(None);
    }
    FORMS
        .iter()
        .find(|(t, _)| *t == token)
        .map(|(_, form)| Some(*form))
}

/// Normaliza un nombre de organización: minúsculas, sin acentos ni puntuación y sin la forma
/// jurídica final (`Telefónica, S.A.` → `telefonica` + `sa`). `None` si la clave queda
/// demasiado corta para compararla con seguridad.
pub fn org_name(name: &str) -> Option<OrgName> {
    let mut folded = String::with_capacity(name.len());
    for c in name.chars().flat_map(char::to_lowercase) {
        match c {
            '.' | '\'' | '’' => {}
            'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' => folded.push('a'),
            'é' | 'è' | 'ê' | 'ë' => folded.push('e'),
            'í' | 'ì' | 'î' | 'ï' => folded.push('i'),
            'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' => folded.push('o'),
            'ú' | 'ù' | 'û' | 'ü' => folded.push('u'),
            'ñ' => folded.push('n'),
            'ç' => folded.push('c'),
            'ß' => folded.push_str("ss"),
            'æ' => folded.push_str("ae"),
            'œ' => folded.push_str("oe"),
            c if c.is_alphanumeric() => folded.push(c),
            _ => folded.push(' '),
        }
    }
    let mut tokens: Vec<&str> = folded.split_whitespace().collect();
    if tokens.first() == Some(&"the") {
        tokens.remove(0);
    }
    let mut forms = BTreeSet::new();
    while tokens.len() > 1 {
        let Some(form) = tokens.last().and_then(|t| legal_form(t)) else {
            break;
        };
        forms.extend(form);
        tokens.pop();
    }
    let key = tokens.join(" ");
    (key.chars().count() >= 3).then_some(OrgName { key, forms })
}

struct Written {
    edges: Vec<Edge>,
    kept: BTreeSet<String>,
    added: u32,
}

/// Guarda las derivaciones de una capa de reglas. Devuelve las relaciones que pueden ser
/// premisa de la capa siguiente (inferidas o verificadas, no disputadas ni refutadas).
fn write(
    tx: &Transaction<'_>,
    derivations: Vec<Derivation>,
    now: &str,
    written: &mut Written,
) -> Result<Vec<Edge>> {
    let mut groups: BTreeMap<(String, String, &'static str), Vec<Derivation>> = BTreeMap::new();
    for d in derivations {
        if d.from == d.to {
            continue;
        }
        groups
            .entry((d.from.clone(), d.to.clone(), d.rule.produces))
            .or_default()
            .push(d);
    }
    let mut usable = Vec::new();
    for ((from, to, kind), mut group) in groups {
        group.sort_by(|a, b| {
            b.confidence
                .total_cmp(&a.confidence)
                .then_with(|| a.rule.id.cmp(b.rule.id))
        });
        group.truncate(MAX_DERIVATIONS);
        let best = &group[0];
        let existing: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT id, rule_id, status FROM relationship
                 WHERE from_id = ?1 AND to_id = ?2 AND kind = ?3",
                params![from, to, kind],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (id, status) = match existing {
            // Un hecho observado con el mismo tipo prevalece sobre la inferencia.
            Some((_, None, _)) => continue,
            Some((id, Some(_), status)) => {
                let current =
                    RelationshipStatus::parse(&status).unwrap_or(RelationshipStatus::Inferred);
                let status = if current.is_analyst_decision() {
                    current
                } else {
                    RelationshipStatus::Inferred
                };
                tx.execute(
                    "UPDATE relationship SET status = ?2, confidence = ?3, rule_id = ?4,
                         first_seen = ?5, last_seen = ?6
                     WHERE id = ?1",
                    params![
                        id,
                        status.as_str(),
                        best.confidence,
                        best.rule.id,
                        best.first_seen,
                        best.last_seen
                    ],
                )?;
                (id, status)
            }
            None => {
                let id = Uuid::now_v7().to_string();
                tx.execute(
                    "INSERT INTO relationship (id, from_id, to_id, kind, status, confidence,
                         first_seen, last_seen, rule_id)
                     VALUES (?1, ?2, ?3, ?4, 'inferred', ?5, ?6, ?7, ?8)",
                    params![
                        id,
                        from,
                        to,
                        kind,
                        best.confidence,
                        best.first_seen,
                        best.last_seen,
                        best.rule.id
                    ],
                )?;
                written.added += 1;
                (id, RelationshipStatus::Inferred)
            }
        };

        for derivation in &group {
            let derivation_id = Uuid::now_v7().to_string();
            tx.execute(
                "INSERT INTO inference_derivation (id, relationship_id, rule_id, confidence, computed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![derivation_id, id, derivation.rule.id, derivation.confidence, now],
            )?;
            for (position, premise) in derivation.premises.iter().enumerate() {
                let (relationship, observation) = match premise {
                    Premise::Relationship(r) => (Some(r.as_str()), None),
                    Premise::Observation(o) => (None, Some(o.as_str())),
                };
                tx.execute(
                    "INSERT INTO inference_premise (derivation_id, position, premise_relationship_id, observation_id)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![derivation_id, position as i64, relationship, observation],
                )?;
                tx.execute(
                    "INSERT OR IGNORE INTO relationship_support (relationship_id, observation_id, premise_relationship_id)
                     VALUES (?1, ?2, ?3)",
                    params![id, observation, relationship],
                )?;
            }
        }

        let edge = Edge {
            id: id.clone(),
            from,
            to,
            kind: kind.to_owned(),
            confidence: premise_confidence(status.as_str(), best.confidence),
            first_seen: best.first_seen.clone(),
            last_seen: best.last_seen.clone(),
        };
        written.kept.insert(id);
        written.edges.push(edge.clone());
        if matches!(
            status,
            RelationshipStatus::Inferred | RelationshipStatus::AnalystVerified
        ) {
            usable.push(edge);
        }
    }
    Ok(usable)
}

/// Recalcula todas las inferencias de la investigación dentro de la transacción.
pub(crate) fn infer(tx: &Transaction<'_>) -> Result<InferenceStats> {
    let now = time_fmt::now();
    tx.execute("DELETE FROM inference_derivation", [])?;
    tx.execute(
        "DELETE FROM relationship_support
         WHERE relationship_id IN (SELECT id FROM relationship WHERE rule_id IS NOT NULL)",
        [],
    )?;
    let previous: BTreeSet<String> = {
        let mut stmt = tx.prepare(
            "SELECT id FROM relationship WHERE rule_id IS NOT NULL AND status = 'inferred'",
        )?;
        stmt.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };

    let snapshot = load(tx)?;
    let mut written = Written {
        edges: Vec::new(),
        kept: BTreeSet::new(),
        added: 0,
    };

    // Capa 1: desde hechos.
    let mut first = rule_alias_name(&snapshot);
    first.extend(rule_similar_name(&snapshot));
    first.extend(rule_official_website(&snapshot));
    first.extend(rule_certificate_subject(&snapshot));
    let usable = write(tx, first, &now, &mut written)?;

    // Capa 2: puede usar inferencias de la capa 1.
    let controlled: Vec<Edge> = usable
        .into_iter()
        .filter(|e| e.kind == "controlled_by")
        .collect();
    write(
        tx,
        rule_group_asset(&snapshot, &controlled),
        &now,
        &mut written,
    )?;

    let mut removed = 0;
    for id in previous.difference(&written.kept) {
        tx.execute("DELETE FROM relationship WHERE id = ?1", [id])?;
        removed += 1;
    }
    let total: i64 = tx.query_row(
        "SELECT count(*) FROM relationship WHERE rule_id IS NOT NULL",
        [],
        |r| r.get(0),
    )?;
    Ok(InferenceStats {
        added: written.added,
        removed,
        total: u32::try_from(total).unwrap_or(u32::MAX),
    })
}

/// Recalcula y, si algo cambia, lo registra en el historial como acción del sistema.
pub(crate) fn infer_and_log(tx: &Transaction<'_>) -> Result<InferenceStats> {
    let stats = infer(tx)?;
    if stats.added > 0 || stats.removed > 0 {
        activity::append(
            tx,
            &time_fmt::now(),
            &NewActivity {
                actor: Actor::System,
                action: ActivityAction::InferenceUpdated,
                target_kind: Some("investigation"),
                target_id: None,
                details: serde_json::json!({
                    "added": stats.added,
                    "removed": stats.removed,
                    "total": stats.total,
                }),
            },
        )?;
    }
    Ok(stats)
}

// ── Operaciones y vistas ────────────────────────────────────────────────────────────────

fn entity_summary(tx: &rusqlite::Connection, id: &str) -> Result<EntitySummary> {
    tx.query_row(
        "SELECT id, kind, display_value, first_seen, last_seen FROM entity WHERE id = ?1",
        [id],
        |r| {
            Ok(EntitySummary {
                id: r.get(0)?,
                kind: r.get(1)?,
                value: r.get(2)?,
                first_seen: r.get(3)?,
                last_seen: r.get(4)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| StoreError::EntityNotFound(id.to_owned()))
}

impl InvestigationFile {
    pub(crate) fn run_inference(&mut self) -> Result<InferenceStats> {
        let tx = self.conn.transaction()?;
        let stats = infer_and_log(&tx)?;
        tx.commit()?;
        Ok(stats)
    }

    pub(crate) fn set_relationship_status(
        &mut self,
        relationship: &str,
        decision: AnalystDecision,
        reason: Option<&str>,
    ) -> Result<()> {
        let reason = reason
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(|r| r.chars().take(MAX_REASON_CHARS).collect::<String>());
        let tx = self.conn.transaction()?;
        let row: Option<(String, Option<String>, String, String, String)> = tx
            .query_row(
                "SELECT r.status, r.rule_id, r.kind, f.display_value, t.display_value
                 FROM relationship r
                 JOIN entity f ON f.id = r.from_id
                 JOIN entity t ON t.id = r.to_id
                 WHERE r.id = ?1",
                [relationship],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let (previous, rule_id, kind, from, to) =
            row.ok_or_else(|| StoreError::RelationshipNotFound(relationship.to_owned()))?;

        match decision {
            AnalystDecision::Verified | AnalystDecision::Disputed | AnalystDecision::Refuted => {
                let status = match decision {
                    AnalystDecision::Verified => RelationshipStatus::AnalystVerified,
                    AnalystDecision::Disputed => RelationshipStatus::Disputed,
                    _ => RelationshipStatus::Refuted,
                };
                tx.execute(
                    "UPDATE relationship SET status = ?2 WHERE id = ?1",
                    params![relationship, status.as_str()],
                )?;
            }
            AnalystDecision::Automatic if rule_id.is_some() => {
                tx.execute(
                    "UPDATE relationship SET status = 'inferred' WHERE id = ?1",
                    [relationship],
                )?;
            }
            AnalystDecision::Automatic => {
                tx.execute(
                    "UPDATE relationship SET status = 'observed' WHERE id = ?1",
                    [relationship],
                )?;
                crate::ingest::recompute_relationship(&tx, relationship)?;
            }
        }
        let status: String = tx.query_row(
            "SELECT status FROM relationship WHERE id = ?1",
            [relationship],
            |r| r.get(0),
        )?;
        if status == previous && reason.is_none() {
            return Ok(());
        }
        let mut details = serde_json::json!({
            "subject": from,
            "kind": kind,
            "object": to,
            "status": { "from": previous, "to": status },
        });
        if let Some(reason) = &reason {
            details["reason"] = serde_json::Value::String(reason.clone());
        }
        activity::append(
            &tx,
            &time_fmt::now(),
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::RelationshipStatusChanged,
                target_kind: Some("relationship"),
                target_id: Some(relationship),
                details,
            },
        )?;
        // Las premisas han cambiado: las inferencias que dependían de ellas se recalculan.
        infer_and_log(&tx)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn inference_overview(&self) -> Result<InferenceOverview> {
        const LIMIT: usize = 2000;
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.kind, r.status, r.confidence, r.rule_id,
                    (SELECT count(*) FROM inference_derivation d WHERE d.relationship_id = r.id),
                    f.id, f.kind, f.display_value, f.first_seen, f.last_seen,
                    t.id, t.kind, t.display_value, t.first_seen, t.last_seen
             FROM relationship r
             JOIN entity f ON f.id = r.from_id
             JOIN entity t ON t.id = r.to_id
             WHERE r.rule_id IS NOT NULL
             ORDER BY r.status = 'inferred' DESC, r.confidence DESC, f.canonical_value
             LIMIT ?1",
        )?;
        let mut items = stmt
            .query_map([LIMIT as i64 + 1], |r| {
                Ok(InferenceItem {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    status: r.get(2)?,
                    confidence: r.get(3)?,
                    rule_id: r.get(4)?,
                    derivations: crate::views::count(r.get(5)?),
                    from: EntitySummary {
                        id: r.get(6)?,
                        kind: r.get(7)?,
                        value: r.get(8)?,
                        first_seen: r.get(9)?,
                        last_seen: r.get(10)?,
                    },
                    to: EntitySummary {
                        id: r.get(11)?,
                        kind: r.get(12)?,
                        value: r.get(13)?,
                        first_seen: r.get(14)?,
                        last_seen: r.get(15)?,
                    },
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let truncated = items.len() > LIMIT;
        items.truncate(LIMIT);

        let mut counts: HashMap<String, u32> = HashMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT rule_id, count(*) FROM relationship WHERE rule_id IS NOT NULL GROUP BY rule_id",
        )?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (rule, n) = row?;
            counts.insert(rule, crate::views::count(n));
        }
        let rules = RULES
            .iter()
            .map(|rule| RuleSummary {
                id: rule.id.to_owned(),
                produces: rule.produces.to_owned(),
                weight: rule.weight,
                count: counts.get(rule.id).copied().unwrap_or(0),
            })
            .collect();
        Ok(InferenceOverview {
            rules,
            items,
            truncated,
        })
    }

    pub(crate) fn explain_relationship(
        &self,
        relationship: &str,
    ) -> Result<RelationshipExplanation> {
        type Row = (
            String,
            String,
            String,
            f64,
            Option<String>,
            String,
            String,
            String,
            String,
        );
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT id, kind, status, confidence, rule_id, from_id, to_id, first_seen, last_seen
                 FROM relationship WHERE id = ?1",
                [relationship],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )
            .optional()?;
        let (id, kind, status, confidence, rule_id, from_id, to_id, first_seen, last_seen) =
            row.ok_or_else(|| StoreError::RelationshipNotFound(relationship.to_owned()))?;

        let mut stmt = self.conn.prepare(
            "SELECT o.id, o.predicate, s.name, s.reliability, o.credibility, o.observed_at,
                    o.method, o.raw_artifact_id
             FROM relationship_support rs
             JOIN observation o ON o.id = rs.observation_id
             LEFT JOIN source s ON s.id = o.source_id
             WHERE rs.relationship_id = ?1 AND ?2 IS NULL
             ORDER BY o.observed_at DESC
             LIMIT 200",
        )?;
        let observations = stmt
            .query_map(params![id, rule_id], |r| {
                Ok(SupportView {
                    observation_id: r.get(0)?,
                    predicate: r.get(1)?,
                    source: r.get(2)?,
                    reliability: r.get(3)?,
                    credibility: r.get(4)?,
                    observed_at: r.get(5)?,
                    method: r.get(6)?,
                    artifact_id: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut stmt = self.conn.prepare(
            "SELECT id, rule_id, confidence, computed_at FROM inference_derivation
             WHERE relationship_id = ?1 ORDER BY confidence DESC, rule_id",
        )?;
        let headers = stmt
            .query_map([&id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut premises = self.conn.prepare(
            "SELECT p.premise_relationship_id, p.observation_id,
                    coalesce(rf.display_value, os.display_value),
                    coalesce(rf.id, os.id),
                    coalesce(r.kind, o.predicate),
                    coalesce(rt.display_value, oo.display_value, o.object_value),
                    coalesce(rt.id, oo.id),
                    r.status, r.confidence, s.name, s.reliability, o.credibility
             FROM inference_premise p
             LEFT JOIN relationship r ON r.id = p.premise_relationship_id
             LEFT JOIN entity rf ON rf.id = r.from_id
             LEFT JOIN entity rt ON rt.id = r.to_id
             LEFT JOIN observation o ON o.id = p.observation_id
             LEFT JOIN entity os ON os.id = o.subject_id
             LEFT JOIN entity oo ON oo.id = o.object_id
             LEFT JOIN source s ON s.id = o.source_id
             WHERE p.derivation_id = ?1
             ORDER BY p.position",
        )?;
        let mut derivations = Vec::with_capacity(headers.len());
        for (derivation, rule, derivation_confidence, computed_at) in headers {
            let premises = premises
                .query_map([&derivation], |r| {
                    let status: Option<String> = r.get(7)?;
                    let relationship_confidence: Option<f64> = r.get(8)?;
                    let reliability: Option<String> = r.get(10)?;
                    let credibility: Option<u8> = r.get(11)?;
                    let confidence = match (&status, relationship_confidence) {
                        (Some(status), Some(c)) => premise_confidence(status, c),
                        _ => confidence_of(
                            reliability.as_deref().unwrap_or("F"),
                            credibility.unwrap_or(3),
                        ),
                    };
                    Ok(PremiseView {
                        relationship_id: r.get(0)?,
                        observation_id: r.get(1)?,
                        subject: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        subject_id: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                        predicate: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                        object: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                        object_id: r.get(6)?,
                        status,
                        confidence,
                        source: r.get(9)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            derivations.push(DerivationView {
                weight: RULES
                    .iter()
                    .find(|r| r.id == rule)
                    .map_or(0.0, |r| r.weight),
                rule_id: rule,
                confidence: derivation_confidence,
                computed_at,
                premises,
            });
        }

        Ok(RelationshipExplanation {
            from: entity_summary(&self.conn, &from_id)?,
            to: entity_summary(&self.conn, &to_id)?,
            id,
            kind,
            status,
            confidence,
            rule_id,
            first_seen,
            last_seen,
            observations,
            derivations,
        })
    }
}

#[cfg(test)]
mod tests {
    use ghost_core::provenance::{
        ArtifactDraft, ObservationDraft, ObservationObject, Predicate, SourceInfo, SourceOutcome,
    };
    use ghost_core::{EntityRef, InvestigationId, NewInvestigation, OpsecProfile, SourceClass};
    use serde_json::json;

    use super::*;
    use crate::Workspace;
    use crate::model::ChainStatus;

    const GLEIF: SourceInfo = SourceInfo {
        id: "gleif",
        name: "GLEIF",
        class: SourceClass::ThirdPartyPassive,
        reliability: Reliability::A,
        independence_group: "gleif",
        url: "",
    };
    const WIKIDATA: SourceInfo = SourceInfo {
        id: "wikidata",
        name: "Wikidata",
        reliability: Reliability::C,
        independence_group: "wikidata",
        ..GLEIF
    };
    const CT: SourceInfo = SourceInfo {
        id: "ct",
        name: "CT",
        reliability: Reliability::B,
        independence_group: "ct",
        ..GLEIF
    };

    const LEI: Predicate = Predicate::new("org.lei", None);
    const OTHER_NAME: Predicate = Predicate::new("org.other_name", None);
    const PARENT: Predicate = Predicate::new("org.parent", Some("subsidiary_of"));
    const WEBSITE: Predicate = Predicate::new("org.website", Some("official_website"));
    const SAN: Predicate = Predicate::new("cert.san", Some("covers"));
    const SUBJECT: Predicate = Predicate::new("cert.subject_org", Some("issued_to"));

    fn org(name: &str) -> EntityRef {
        EntityRef::organization(name).unwrap()
    }
    fn domain(name: &str) -> EntityRef {
        EntityRef::domain(name).unwrap()
    }
    fn cert(n: u8) -> EntityRef {
        EntityRef::certificate(&format!("{n:02x}").repeat(32), None).unwrap()
    }
    fn entity(e: EntityRef) -> ObservationObject {
        ObservationObject::Entity(e)
    }
    fn literal(v: &str) -> ObservationObject {
        ObservationObject::Literal(v.into())
    }

    fn outcome(
        source: SourceInfo,
        observations: Vec<(EntityRef, Predicate, ObservationObject)>,
    ) -> SourceOutcome {
        SourceOutcome {
            source,
            artifacts: vec![ArtifactDraft {
                fetched_at: "2026-12-01T10:00:00.000Z".into(),
                request_summary: format!("GET {}", source.id),
                media_type: "application/json".into(),
                body: b"{}".to_vec(),
            }],
            observations: observations
                .into_iter()
                .map(|(subject, predicate, object)| ObservationDraft {
                    subject,
                    predicate,
                    object,
                    observed_at: "2026-12-01T10:00:00.000Z".into(),
                    method: "test",
                    credibility: Credibility::PROBABLE,
                    transformations: vec![],
                    qualifiers: json!({}),
                    artifact: Some(0),
                })
                .collect(),
            warnings: vec![],
            notes: vec![],
        }
    }

    /// Grupo de ejemplo: matriz con web oficial, filial con certificado OV, un nombre escrito de
    /// otra forma y dos empresas homónimas con LEIs distintos.
    fn scenario() -> (tempfile::TempDir, Workspace, InvestigationId) {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let id = ws
            .create(&NewInvestigation {
                name: "Grupo".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Standard,
            })
            .unwrap()
            .id;
        let run = ws
            .begin_run(id, "organization", &org("TELEFONICA SA"), &json!({}))
            .unwrap();
        let parent = org("TELEFONICA SA");
        let child = org("TELEFONICA DE ESPANA SAU");
        ws.ingest(
            id,
            run,
            &outcome(
                GLEIF,
                vec![
                    (parent.clone(), LEI, literal("549300EEJH4FEPDBBR25")),
                    (parent.clone(), OTHER_NAME, literal("Grupo Telefónica")),
                    (child.clone(), PARENT, entity(parent.clone())),
                    (org("ACME LTD"), LEI, literal("AAAAAAAAAAAAAAAAAA01")),
                    (org("ACME INC"), LEI, literal("AAAAAAAAAAAAAAAAAA02")),
                ],
            ),
        )
        .unwrap();
        ws.ingest(
            id,
            run,
            &outcome(
                WIKIDATA,
                vec![
                    (
                        parent.clone(),
                        WEBSITE,
                        entity(domain("www.telefonica.com")),
                    ),
                    (
                        org("Grupo Telefonica"),
                        WEBSITE,
                        entity(domain("telefonica.com")),
                    ),
                ],
            ),
        )
        .unwrap();
        ws.ingest(
            id,
            run,
            &outcome(
                CT,
                vec![
                    (cert(1), SAN, entity(domain("movistar.es"))),
                    (cert(1), SAN, entity(domain("www.movistar.es"))),
                    (cert(1), SUBJECT, entity(child)),
                    (cert(2), SUBJECT, entity(org("Telefónica, S.A."))),
                ],
            ),
        )
        .unwrap();
        (dir, ws, id)
    }

    fn find<'a>(
        overview: &'a InferenceOverview,
        from: &str,
        kind: &str,
        to: &str,
    ) -> Option<&'a InferenceItem> {
        overview
            .items
            .iter()
            .find(|i| i.from.value == from && i.kind == kind && i.to.value == to)
    }

    fn same_as_pair(overview: &InferenceOverview, rule: Rule) -> BTreeSet<String> {
        let item = overview
            .items
            .iter()
            .find(|i| i.kind == "same_as" && i.rule_id == rule.id)
            .unwrap();
        BTreeSet::from([item.from.value.clone(), item.to.value.clone()])
    }

    #[test]
    fn rules_infer_control_identity_and_group_assets() {
        let (_dir, ws, id) = scenario();
        let stats = ws.run_inference(id).unwrap();
        assert!(stats.added > 0);
        let overview = ws.inference_overview(id).unwrap();

        // Web oficial (www.) → control del dominio registrable.
        let website = find(
            &overview,
            "telefonica.com",
            "controlled_by",
            "TELEFONICA SA",
        )
        .unwrap();
        assert_eq!(website.rule_id, DOMAIN_OFFICIAL_WEBSITE.id);
        assert_eq!(website.status, "inferred");
        // Certificado OV de la filial: dos SAN del mismo dominio registrable = dos derivaciones.
        let by_cert = find(
            &overview,
            "movistar.es",
            "controlled_by",
            "TELEFONICA DE ESPANA SAU",
        )
        .unwrap();
        assert_eq!(by_cert.rule_id, DOMAIN_CERTIFICATE_SUBJECT.id);
        assert_eq!(by_cert.derivations, 2);
        assert!(
            find(
                &overview,
                "www.movistar.es",
                "controlled_by",
                "TELEFONICA DE ESPANA SAU"
            )
            .is_none()
        );
        // Capa 2: el dominio de la filial es un activo del grupo.
        let group = find(&overview, "movistar.es", "group_asset_of", "TELEFONICA SA").unwrap();
        assert!(group.confidence < by_cert.confidence);
        // Mismo nombre escrito de otra forma, y otro nombre registrado por GLEIF.
        assert_eq!(
            same_as_pair(&overview, ORG_SIMILAR_NAME),
            BTreeSet::from(["TELEFONICA SA".to_owned(), "Telefónica, S.A.".to_owned()])
        );
        assert_eq!(
            same_as_pair(&overview, ORG_ALIAS_NAME),
            BTreeSet::from(["TELEFONICA SA".to_owned(), "Grupo Telefonica".to_owned()])
        );
        // LEIs distintos: entidades jurídicas distintas que comparten nombre, no la misma.
        let acme: Vec<&InferenceItem> = overview
            .items
            .iter()
            .filter(|i| i.from.value.starts_with("ACME"))
            .collect();
        assert_eq!(acme.len(), 1);
        assert_eq!(acme[0].kind, "shares_name_with");
        assert_eq!(acme[0].rule_id, ORG_SHARED_NAME.id);

        let summary = overview
            .rules
            .iter()
            .find(|r| r.id == DOMAIN_GROUP_ASSET.id)
            .unwrap();
        assert_eq!(summary.count, 1);

        // Idempotente.
        let again = ws.run_inference(id).unwrap();
        assert_eq!(
            (again.added, again.removed, again.total),
            (0, 0, stats.total)
        );
    }

    #[test]
    fn explanations_list_rule_and_premises() {
        let (_dir, ws, id) = scenario();
        ws.run_inference(id).unwrap();
        let overview = ws.inference_overview(id).unwrap();
        let group = find(&overview, "movistar.es", "group_asset_of", "TELEFONICA SA").unwrap();
        let explanation = ws.explain_relationship(id, &group.id).unwrap();
        assert_eq!(explanation.rule_id.as_deref(), Some(DOMAIN_GROUP_ASSET.id));
        assert!(explanation.observations.is_empty());
        let derivation = &explanation.derivations[0];
        let kinds: Vec<&str> = derivation
            .premises
            .iter()
            .map(|p| p.predicate.as_str())
            .collect();
        assert_eq!(kinds, ["controlled_by", "subsidiary_of"]);
        assert_eq!(derivation.premises[0].status.as_deref(), Some("inferred"));
        let expected = DOMAIN_GROUP_ASSET.weight
            * derivation
                .premises
                .iter()
                .map(|p| p.confidence)
                .fold(1.0, f64::min);
        assert!((derivation.confidence - expected).abs() < 1e-9);

        // Una relación observada se explica con sus observaciones.
        let premise = derivation.premises[1].relationship_id.clone().unwrap();
        let observed = ws.explain_relationship(id, &premise).unwrap();
        assert!(observed.rule_id.is_none() && observed.derivations.is_empty());
        assert_eq!(observed.observations[0].source.as_deref(), Some("GLEIF"));
    }

    #[test]
    fn analyst_decisions_drive_and_survive_recalculation() {
        let (_dir, ws, id) = scenario();
        ws.run_inference(id).unwrap();
        let overview = ws.inference_overview(id).unwrap();
        let group = find(&overview, "movistar.es", "group_asset_of", "TELEFONICA SA")
            .unwrap()
            .clone();
        let premise = ws.explain_relationship(id, &group.id).unwrap().derivations[0].premises[1]
            .relationship_id
            .clone()
            .unwrap();

        // Refutar la premisa (filial) retira la inferencia que dependía de ella.
        ws.set_relationship_status(
            id,
            &premise,
            AnalystDecision::Refuted,
            Some("  Vendida en 2025 "),
        )
        .unwrap();
        let overview = ws.inference_overview(id).unwrap();
        assert!(find(&overview, "movistar.es", "group_asset_of", "TELEFONICA SA").is_none());
        let activity = ws.activity(id, None, 10).unwrap();
        assert_eq!(activity[0].action, "inference.updated");
        assert_eq!(activity[1].action, "relationship.status_changed");
        assert_eq!(activity[1].target_id.as_deref(), Some(premise.as_str()));
        let details: serde_json::Value = serde_json::from_str(&activity[1].details).unwrap();
        assert_eq!(details["reason"], "Vendida en 2025");
        assert_eq!(details["status"]["to"], "refuted");
        assert!(matches!(
            ws.verify_activity(id).unwrap(),
            ChainStatus::Valid { .. }
        ));

        // Devolverla al cálculo automático la restaura, y la inferencia vuelve.
        ws.set_relationship_status(id, &premise, AnalystDecision::Automatic, None)
            .unwrap();
        assert_eq!(
            ws.explain_relationship(id, &premise).unwrap().status,
            "observed"
        );
        let overview = ws.inference_overview(id).unwrap();
        let group = find(&overview, "movistar.es", "group_asset_of", "TELEFONICA SA")
            .unwrap()
            .clone();

        // Una inferencia verificada se conserva aunque deje de deducirse.
        ws.set_relationship_status(id, &group.id, AnalystDecision::Verified, None)
            .unwrap();
        ws.set_relationship_status(id, &premise, AnalystDecision::Refuted, None)
            .unwrap();
        let kept = ws.explain_relationship(id, &group.id).unwrap();
        assert_eq!(kept.status, "analyst_verified");
        assert!(kept.derivations.is_empty());
        // Sin cambios no se registra nada.
        let before = ws.activity(id, None, 500).unwrap().len();
        ws.set_relationship_status(id, &premise, AnalystDecision::Refuted, None)
            .unwrap();
        assert_eq!(ws.activity(id, None, 500).unwrap().len(), before);
        // Devolver al cálculo automático una inferencia que ya no se deduce la retira.
        ws.set_relationship_status(id, &group.id, AnalystDecision::Automatic, None)
            .unwrap();
        assert!(matches!(
            ws.explain_relationship(id, &group.id),
            Err(StoreError::RelationshipNotFound(_))
        ));
    }

    #[test]
    fn shared_certificates_do_not_attribute_control() {
        let (_dir, ws, id) = scenario();
        let run = ws
            .begin_run(id, "certificate", &cert(9), &json!({}))
            .unwrap();
        let mut observations: Vec<_> = (0..=MAX_SHARED_CERT_DOMAINS)
            .map(|i| {
                (
                    cert(9),
                    SAN,
                    entity(domain(&format!("customer{i}.example"))),
                )
            })
            .collect();
        observations.push((cert(9), SUBJECT, entity(org("Hosting Provider Inc"))));
        ws.ingest(id, run, &outcome(CT, observations)).unwrap();
        ws.run_inference(id).unwrap();
        let overview = ws.inference_overview(id).unwrap();
        assert!(
            !overview
                .items
                .iter()
                .any(|i| i.to.value == "Hosting Provider Inc")
        );
    }

    #[test]
    fn collection_runs_trigger_inference() {
        let (_dir, ws, id) = scenario();
        let run = ws
            .begin_run(id, "domain", &domain("telefonica.com"), &json!({}))
            .unwrap();
        ws.finish_run(id, run, crate::RunStatus::Ok, &json!({}))
            .unwrap();
        let overview = ws.inference_overview(id).unwrap();
        assert!(
            find(
                &overview,
                "telefonica.com",
                "controlled_by",
                "TELEFONICA SA"
            )
            .is_some()
        );
        let activity = ws.activity(id, None, 2).unwrap();
        assert_eq!(activity[0].action, "inference.updated");
        assert_eq!(activity[0].actor, "system");
    }

    #[test]
    fn organization_names_are_compared_without_legal_form_or_accents() {
        let key = |name: &str| org_name(name).map(|n| n.key);
        let forms = |name: &str| {
            org_name(name)
                .unwrap()
                .forms
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(forms("Telefónica, S.A.U."), ["sa"]);
        assert_eq!(forms("Cloudflare Pte., Ltd."), ["ltd", "pte"]);
        assert_eq!(forms("Cloudflare Limited"), ["ltd"]);
        assert!(forms("Telefonica").is_empty());
        let a = org_name("Cloudflare, Inc.").unwrap();
        let b = org_name("Cloudflare Limited").unwrap();
        let c = org_name("Cloudflare").unwrap();
        assert_eq!(a.key, b.key);
        assert!(!a.compatible(&b) && a.compatible(&c));
        assert_eq!(key("Telefónica, S.A.").as_deref(), Some("telefonica"));
        assert_eq!(key("TELEFONICA SA").as_deref(), Some("telefonica"));
        assert_eq!(key("Google LLC").as_deref(), Some("google"));
        assert_eq!(key("The Example Company Ltd.").as_deref(), Some("example"));
        assert_eq!(
            key("Grupo Ejemplo, S.A. de C.V.").as_deref(),
            Some("grupo ejemplo")
        );
        // Demasiado corto para compararlo con seguridad.
        assert_eq!(key("AB AB"), None);
        // La forma jurídica sola no se elimina (sería un nombre vacío).
        assert_eq!(key("Corporation").as_deref(), Some("corporation"));
    }

    #[test]
    fn rule_ids_are_unique() {
        let ids: BTreeSet<&str> = RULES.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), RULES.len());
        assert!(RULES.iter().all(|r| r.weight > 0.0 && r.weight < 1.0));
    }
}
