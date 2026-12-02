//! Vistas de lectura del módulo Email Intelligence.

use serde::Serialize;

use crate::error::Result;
use crate::file::InvestigationFile;
use crate::views::{EntitySummary, FactView, RunView};

/// Filtración en la que aparece una dirección.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct BreachView {
    pub entity_id: String,
    pub name: String,
    /// Fecha de la filtración (no de su publicación).
    pub date: Option<String>,
    /// Fecha en que HIBP la añadió.
    pub added: Option<String>,
    pub pwn_count: Option<String>,
    pub verified: Option<bool>,
    pub data_classes: Vec<String>,
    /// Dominio del servicio filtrado.
    pub domain: Option<String>,
    pub domain_entity_id: Option<String>,
    /// Hecho «dirección → filtración» (fuentes, fechas).
    pub link: FactView,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct EmailView {
    /// La dirección o el dominio consultado.
    pub target: Option<EntitySummary>,
    /// Dominio de la dirección (o el propio dominio).
    pub domain: Option<EntitySummary>,
    /// Análisis local de la dirección (`email.*`).
    pub address: Vec<FactView>,
    /// MX del dominio.
    pub mx: Vec<FactView>,
    /// SPF, DMARC, MTA-STS, TLS-RPT, BIMI, DKIM e inclusiones del SPF (`mail.*`).
    pub mail: Vec<FactView>,
    /// Última comprobación en HIBP (`breach.count`), si se hizo.
    pub breach_check: Option<FactView>,
    pub breaches: Vec<BreachView>,
    pub runs: Vec<RunView>,
}

fn latest<'a>(facts: &'a [FactView], predicate: &str) -> Option<&'a FactView> {
    facts
        .iter()
        .filter(|f| f.predicate == predicate)
        .max_by(|a, b| a.last_seen.cmp(&b.last_seen))
}

impl InvestigationFile {
    /// `canonical`: dirección (con `@`) o dominio, ya normalizados.
    pub(crate) fn email_view(&self, canonical: &str) -> Result<EmailView> {
        let (target, domain) = match canonical.rsplit_once('@') {
            Some((_, domain)) => (
                self.entity_by_value("email", canonical)?,
                self.entity_by_value("domain", domain)?,
            ),
            None => {
                let domain = self.entity_by_value("domain", canonical)?;
                (domain.clone(), domain)
            }
        };
        let is_email = canonical.contains('@');

        let (address, breach_check, breaches) = match (&target, is_email) {
            (Some(email), true) => {
                let address = self.facts(&email.id, "email.")?;
                let count = self.facts(&email.id, "breach.count")?;
                let mut breaches = Vec::new();
                for link in self.facts(&email.id, "breach.exposed_in")? {
                    let Some(breach_id) = link.object_entity_id.clone() else {
                        continue;
                    };
                    let facts = self.facts(&breach_id, "breach.")?;
                    let literal = |p: &str| latest(&facts, p).map(|f| f.value.clone());
                    let mut data_classes: Vec<String> = facts
                        .iter()
                        .filter(|f| f.predicate == "breach.data_class")
                        .map(|f| f.value.clone())
                        .collect();
                    data_classes.sort();
                    let service = latest(&facts, "breach.domain");
                    breaches.push(BreachView {
                        entity_id: breach_id,
                        name: link.value.clone(),
                        date: literal("breach.date"),
                        added: literal("breach.added"),
                        pwn_count: literal("breach.pwn_count"),
                        verified: literal("breach.verified").map(|v| v == "true"),
                        data_classes,
                        domain: service.map(|f| f.value.clone()),
                        domain_entity_id: service.and_then(|f| f.object_entity_id.clone()),
                        link,
                    });
                }
                // Las más recientes primero.
                breaches.sort_by(|a, b| b.date.cmp(&a.date).then_with(|| a.name.cmp(&b.name)));
                (address, latest(&count, "breach.count").cloned(), breaches)
            }
            _ => (Vec::new(), None, Vec::new()),
        };

        let (mx, mail) = match &domain {
            Some(d) => (self.facts(&d.id, "dns.mx")?, self.facts(&d.id, "mail.")?),
            None => (Vec::new(), Vec::new()),
        };
        let runs = match &target {
            Some(t) => self
                .runs_for(&t.id)?
                .into_iter()
                .filter(|r| r.module == "email")
                .collect(),
            None => Vec::new(),
        };
        Ok(EmailView {
            target,
            domain,
            address,
            mx,
            mail,
            breach_check,
            breaches,
            runs,
        })
    }
}

#[cfg(test)]
mod tests {
    use ghost_core::provenance::{
        ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
        SourceInfo, SourceOutcome,
    };
    use ghost_core::{EntityRef, NewInvestigation, OpsecProfile, SourceClass};
    use serde_json::json;

    use crate::Workspace;

    const HIBP: SourceInfo = SourceInfo {
        id: "hibp",
        name: "Have I Been Pwned",
        class: SourceClass::ThirdPartyPassive,
        reliability: Reliability::B,
        independence_group: "hibp",
        url: "",
    };
    const DNS: SourceInfo = SourceInfo {
        id: "dns",
        name: "DNS",
        class: SourceClass::TargetIndirect,
        independence_group: "dns",
        ..HIBP
    };

    fn outcome(
        source: SourceInfo,
        obs: Vec<(EntityRef, Predicate, ObservationObject)>,
    ) -> SourceOutcome {
        SourceOutcome {
            source,
            artifacts: vec![ArtifactDraft {
                fetched_at: "2026-12-01T10:00:00.000Z".into(),
                request_summary: "test".into(),
                media_type: "application/json".into(),
                body: b"[]".to_vec(),
            }],
            observations: obs
                .into_iter()
                .map(|(subject, predicate, object)| ObservationDraft {
                    subject,
                    predicate,
                    object,
                    observed_at: "2026-12-01T10:00:00.000Z".into(),
                    method: "test",
                    credibility: Credibility::PROBABLE,
                    transformations: vec![],
                    qualifiers: json!({ "present": true }),
                    artifact: Some(0),
                })
                .collect(),
            warnings: vec![],
            notes: vec![],
        }
    }

    #[test]
    fn email_view_joins_address_domain_mail_and_breaches() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let id = ws
            .create(&NewInvestigation {
                name: "Mail".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Standard,
            })
            .unwrap()
            .id;
        let email = EntityRef::email("ana@example.com").unwrap();
        let domain = EntityRef::domain("example.com").unwrap();
        let adobe = EntityRef::breach("Adobe", Some("Adobe")).unwrap();
        let run = ws.begin_run(id, "email", &email, &json!({})).unwrap();
        let lit = |v: &str| ObservationObject::Literal(v.into());
        let ent = ObservationObject::Entity;

        ws.ingest(
            id,
            run,
            &outcome(
                DNS,
                vec![
                    (
                        domain.clone(),
                        Predicate::DNS_MX,
                        ent(EntityRef::domain("mx.example.net").unwrap()),
                    ),
                    (
                        domain.clone(),
                        Predicate::new("mail.spf", None),
                        lit("v=spf1 -all"),
                    ),
                    (
                        domain.clone(),
                        Predicate::new("mail.dmarc", None),
                        lit("v=DMARC1; p=reject"),
                    ),
                ],
            ),
        )
        .unwrap();
        ws.ingest(
            id,
            run,
            &outcome(
                HIBP,
                vec![
                    (
                        email.clone(),
                        Predicate::new("breach.count", None),
                        lit("1"),
                    ),
                    (
                        email.clone(),
                        Predicate::new("breach.exposed_in", Some("exposed_in")),
                        ent(adobe.clone()),
                    ),
                    (
                        adobe.clone(),
                        Predicate::new("breach.date", None),
                        lit("2013-10-04"),
                    ),
                    (
                        adobe.clone(),
                        Predicate::new("breach.data_class", None),
                        lit("Passwords"),
                    ),
                    (
                        adobe.clone(),
                        Predicate::new("breach.data_class", None),
                        lit("Email addresses"),
                    ),
                    (
                        adobe,
                        Predicate::new("breach.domain", Some("breach_of")),
                        ent(EntityRef::domain("adobe.com").unwrap()),
                    ),
                ],
            ),
        )
        .unwrap();

        let view = ws.email_view(id, "ana@example.com").unwrap();
        assert_eq!(view.target.as_ref().unwrap().kind, "email");
        assert_eq!(view.domain.as_ref().unwrap().value, "example.com");
        assert_eq!(view.mx.len(), 1);
        assert_eq!(view.mail.len(), 2);
        assert_eq!(view.breach_check.as_ref().unwrap().value, "1");
        assert_eq!(view.breaches.len(), 1);
        let adobe = &view.breaches[0];
        assert_eq!(adobe.name, "Adobe");
        assert_eq!(adobe.date.as_deref(), Some("2013-10-04"));
        assert_eq!(adobe.data_classes, ["Email addresses", "Passwords"]);
        assert_eq!(adobe.domain.as_deref(), Some("adobe.com"));
        assert_eq!(view.runs.len(), 1);

        // El dominio solo: postura de correo sin dirección ni filtraciones.
        let by_domain = ws.email_view(id, "example.com").unwrap();
        assert_eq!(by_domain.mail.len(), 2);
        assert!(by_domain.breaches.is_empty() && by_domain.address.is_empty());
    }
}
