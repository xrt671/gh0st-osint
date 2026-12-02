//! Análisis local de una dirección de correo: sin red.
//!
//! Separa la parte local y el dominio, detecta subdirecciones (`ana+news@`), buzones de función
//! (`info@`, `soporte@`) y proveedores gratuitos o desechables según listas incluidas en
//! `assets/data`. Nada de esto prueba que la dirección exista ni quién la usa.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    Credibility, ObservationDraft, ObservationObject, Predicate, Reliability, SourceInfo,
    SourceOutcome,
};
use serde_json::json;

pub const SOURCE: SourceInfo = SourceInfo {
    id: "email_syntax",
    name: "Análisis de la dirección (local)",
    class: SourceClass::Local,
    reliability: Reliability::A,
    independence_group: "local_email",
    url: "",
};

/// La dirección pertenece a este dominio.
pub const DOMAIN: Predicate = Predicate::new("email.domain", Some("at_domain"));
pub const LOCAL_PART: Predicate = Predicate::new("email.local_part", None);
/// Etiqueta de subdirección (`news` en `ana+news@`).
pub const TAG: Predicate = Predicate::new("email.tag", None);
/// `role` (buzón de función), `free` (proveedor gratuito) o `disposable` (desechable).
pub const CATEGORY: Predicate = Predicate::new("email.category", None);

const METHOD: &str = "email-syntax";

fn list(text: &'static str) -> BTreeSet<&'static str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

static FREE: LazyLock<BTreeSet<&str>> = LazyLock::new(|| {
    list(include_str!(
        "../../../assets/data/free-email-providers.txt"
    ))
});
static DISPOSABLE: LazyLock<BTreeSet<&str>> = LazyLock::new(|| {
    list(include_str!(
        "../../../assets/data/disposable-email-domains.txt"
    ))
});
static ROLES: LazyLock<BTreeSet<&str>> =
    LazyLock::new(|| list(include_str!("../../../assets/data/role-accounts.txt")));

/// Selectores DKIM que se prueban (`assets/data/dkim-selectors.txt`).
pub fn dkim_selectors() -> Vec<&'static str> {
    list(include_str!("../../../assets/data/dkim-selectors.txt"))
        .into_iter()
        .collect()
}

/// Dominio de una dirección ya normalizada.
pub fn domain_of(email: &EntityRef) -> Option<EntityRef> {
    let (_, domain) = email.canonical().rsplit_once('@')?;
    EntityRef::domain(domain).ok()
}

pub fn analyze(email: &EntityRef, observed_at: &str) -> SourceOutcome {
    let canonical = email.canonical();
    let (local, domain_name) = canonical.rsplit_once('@').unwrap_or((canonical, ""));
    let mut observations = Vec::new();
    let draft = |predicate, object, qualifiers| ObservationDraft {
        subject: email.clone(),
        predicate,
        object,
        observed_at: observed_at.to_owned(),
        method: METHOD,
        credibility: Credibility::CONFIRMED,
        transformations: vec!["email-normalize"],
        qualifiers,
        artifact: None,
    };
    let literal = |v: &str| ObservationObject::Literal(v.to_owned());

    if let Some(domain) = domain_of(email) {
        observations.push(draft(DOMAIN, ObservationObject::Entity(domain), json!({})));
    }
    observations.push(draft(LOCAL_PART, literal(local), json!({})));
    let (base, tag) = match local.split_once('+') {
        Some((base, tag)) if !base.is_empty() && !tag.is_empty() => (base, Some(tag)),
        _ => (local, None),
    };
    if let Some(tag) = tag {
        observations.push(draft(TAG, literal(tag), json!({ "base": base })));
    }
    if ROLES.contains(base) {
        observations.push(draft(
            CATEGORY,
            literal("role"),
            json!({ "list": "role-accounts" }),
        ));
    }
    if FREE.contains(domain_name) {
        observations.push(draft(
            CATEGORY,
            literal("free"),
            json!({ "list": "free-email-providers" }),
        ));
    }
    if DISPOSABLE.contains(domain_name) {
        observations.push(draft(
            CATEGORY,
            literal("disposable"),
            json!({ "list": "disposable-email-domains" }),
        ));
    }
    SourceOutcome {
        source: SOURCE,
        artifacts: Vec::new(),
        observations,
        warnings: Vec::new(),
        notes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(outcome: &SourceOutcome, predicate: Predicate) -> Vec<String> {
        outcome
            .observations
            .iter()
            .filter(|o| o.predicate == predicate)
            .map(|o| match &o.object {
                ObservationObject::Literal(v) => v.clone(),
                ObservationObject::Entity(e) => e.canonical().to_owned(),
            })
            .collect()
    }

    #[test]
    fn detects_tags_roles_and_providers() {
        let email = EntityRef::email("Info+Web@gmail.com").unwrap();
        let outcome = analyze(&email, "t");
        assert_eq!(values(&outcome, DOMAIN), ["gmail.com"]);
        assert_eq!(values(&outcome, TAG), ["web"]);
        assert_eq!(values(&outcome, CATEGORY), ["role", "free"]);

        let person = EntityRef::email("ana.garcia@example.com").unwrap();
        let outcome = analyze(&person, "t");
        assert!(values(&outcome, CATEGORY).is_empty());
        assert!(values(&outcome, TAG).is_empty());
        assert!(outcome.observations.iter().all(|o| o.artifact.is_none()));

        let throwaway = EntityRef::email("x@mailinator.com").unwrap();
        assert_eq!(values(&analyze(&throwaway, "t"), CATEGORY), ["disposable"]);
    }

    #[test]
    fn selector_list_is_loaded() {
        let selectors = dkim_selectors();
        assert!(selectors.contains(&"google") && selectors.contains(&"selector1"));
        assert!(selectors.iter().all(|s| !s.starts_with('#')));
    }
}
