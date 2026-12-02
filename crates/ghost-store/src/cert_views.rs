//! Vistas de lectura del módulo Certificate Intelligence.

use std::collections::BTreeMap;

use ghost_core::entity::registrable_domain;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::error::Result;
use crate::file::InvestigationFile;
use crate::views::{EntitySummary, FactView, RunView};

/// Un certificado con sus datos principales ya extraídos de sus hechos.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CertificateSummary {
    pub entity_id: String,
    pub sha256: String,
    pub label: String,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    /// Organización emisora (entidad enlazada por `issued_by`).
    pub issuer_org: Option<String>,
    pub issuer_org_id: Option<String>,
    /// Organización titular verificada por la CA (OV/EV).
    pub subject_org: Option<String>,
    pub subject_org_id: Option<String>,
    pub serial: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub public_key: Option<String>,
    pub signature_algorithm: Option<String>,
    /// `dv`, `ov`, `iv`, `ev`.
    pub validation: Option<String>,
    /// `leaf`, `ca`, `precertificate`.
    pub kind: Option<String>,
    pub sha1: Option<String>,
    /// Último estado de revocación conocido por el monitor de CT.
    pub revoked: Option<bool>,
    /// Nombres del SAN (`*.` delante de los comodines) y direcciones IP.
    pub names: Vec<String>,
    /// Cubre el dominio consultado (directamente o por comodín), no solo un subdominio.
    pub covers_target: bool,
    /// El servidor del dominio lo presentó en un handshake TLS.
    pub served: bool,
    /// Visto en Certificate Transparency.
    pub in_ct: bool,
    pub sources: Vec<String>,
    pub first_seen: String,
    pub last_seen: String,
}

/// Dominio de otra organización/registro que comparte certificado con el objetivo.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct RelatedDomain {
    pub entity_id: String,
    pub value: String,
    /// Certificados del objetivo en los que aparece.
    pub certificates: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct TlsView {
    /// Protocolo, cifrado, verificación y certificado servido.
    pub facts: Vec<FactView>,
    /// Cadena presentada en el handshake más reciente (hoja primero).
    pub chain: Vec<CertificateSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CertificateView {
    pub domain: Option<EntitySummary>,
    /// Certificados que cubren el dominio o sus subdominios, del que caduca más tarde al que
    /// caducó antes.
    pub certificates: Vec<CertificateSummary>,
    /// Hay más certificados que los devueltos.
    pub truncated: bool,
    /// Dominios con otro dominio registrable que aparecen en los mismos certificados.
    pub related_domains: Vec<RelatedDomain>,
    pub tls: TlsView,
    pub runs: Vec<RunView>,
}

const MAX_CERTIFICATES: usize = 1_000;
const MAX_CHAIN: usize = 10;

/// Certificados que cubren `?1` o un subdominio suyo, o que su servidor presentó.
const CERTIFICATES_OF: &str = "
    SELECT r.from_id FROM relationship r
    JOIN entity d ON d.id = r.to_id AND d.kind = 'domain'
    WHERE r.kind IN ('covers', 'covers_wildcard') AND r.status <> 'refuted'
      AND (d.canonical_value = ?1 OR substr(d.canonical_value, -length(?1) - 1) = '.' || ?1)
    UNION
    -- Comodín de un nivel superior: *.example.com cubre www.example.com.
    SELECT r.from_id FROM relationship r
    JOIN entity d ON d.id = r.to_id AND d.kind = 'domain'
    WHERE r.kind = 'covers_wildcard' AND r.status <> 'refuted'
      AND substr(?1, -length(d.canonical_value) - 1) = '.' || d.canonical_value
      AND instr(substr(?1, 1, length(?1) - length(d.canonical_value) - 1), '.') = 0
    UNION
    SELECT r.to_id FROM relationship r
    JOIN entity d ON d.id = r.from_id AND d.kind = 'domain'
    WHERE r.kind = 'serves_certificate' AND d.canonical_value = ?1";

fn latest<'a>(facts: &'a [FactView], predicate: &str) -> Option<&'a FactView> {
    facts
        .iter()
        .filter(|f| f.predicate == predicate)
        .max_by(|a, b| a.last_seen.cmp(&b.last_seen))
}

fn literal(facts: &[FactView], predicate: &str) -> Option<String> {
    latest(facts, predicate).map(|f| f.value.clone())
}

impl InvestigationFile {
    fn certificate_summary(
        &self,
        cert_id: &str,
        target_id: Option<&str>,
        target_name: &str,
    ) -> Result<Option<CertificateSummary>> {
        let Some((sha256, label, first_seen, last_seen)) = self
            .conn
            .query_row(
                "SELECT canonical_value, display_value, first_seen, last_seen FROM entity
                 WHERE id = ?1 AND kind = 'certificate'",
                [cert_id],
                |r| Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let facts = self.facts(cert_id, "cert.")?;
        let mut sources: Vec<String> = facts.iter().flat_map(|f| f.sources.clone()).collect();
        sources.sort();
        sources.dedup();

        let mut names = Vec::new();
        for fact in &facts {
            match fact.predicate.as_str() {
                "cert.san" | "cert.san_ip" => names.push(fact.value.clone()),
                "cert.san_wildcard" => names.push(format!("*.{}", fact.value)),
                _ => {}
            }
        }
        names.sort();
        names.dedup();

        let org = |predicate: &str| {
            latest(&facts, predicate).map(|f| (f.value.clone(), f.object_entity_id.clone()))
        };
        let (issuer_org, issuer_org_id) = org("cert.issuer_org").unzip();
        let (subject_org, subject_org_id) = org("cert.subject_org").unzip();

        let in_ct: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM observation o JOIN source s ON s.id = o.source_id
                            WHERE o.subject_id = ?1 AND s.independence_group = 'ct')",
            [cert_id],
            |r| r.get(0),
        )?;
        let served = match target_id {
            Some(target_id) => self.conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM relationship WHERE from_id = ?1 AND to_id = ?2
                                AND kind = 'serves_certificate')",
                params![target_id, cert_id],
                |r| r.get(0),
            )?,
            None => false,
        };
        let covers_target: bool = self.conn.query_row(
                    "SELECT EXISTS (
                        SELECT 1 FROM relationship r JOIN entity d ON d.id = r.to_id
                        WHERE r.from_id = ?1 AND r.status <> 'refuted' AND (
                          (r.kind = 'covers' AND d.canonical_value = ?2)
                          OR (r.kind = 'covers_wildcard' AND d.canonical_value = ?2)
                          OR (r.kind = 'covers_wildcard'
                              AND substr(?2, -length(d.canonical_value) - 1) = '.' || d.canonical_value
                              AND instr(substr(?2, 1, length(?2) - length(d.canonical_value) - 1), '.') = 0)))",
                    params![cert_id, target_name],
                    |r| r.get(0),
                )?;

        Ok(Some(CertificateSummary {
            entity_id: cert_id.to_owned(),
            sha256,
            label,
            subject: literal(&facts, "cert.subject"),
            issuer: literal(&facts, "cert.issuer"),
            issuer_org,
            issuer_org_id: issuer_org_id.flatten(),
            subject_org,
            subject_org_id: subject_org_id.flatten(),
            serial: literal(&facts, "cert.serial"),
            not_before: literal(&facts, "cert.not_before"),
            not_after: literal(&facts, "cert.not_after"),
            public_key: literal(&facts, "cert.public_key"),
            signature_algorithm: literal(&facts, "cert.signature_algorithm"),
            validation: literal(&facts, "cert.validation"),
            kind: literal(&facts, "cert.kind"),
            sha1: literal(&facts, "cert.sha1"),
            revoked: literal(&facts, "cert.revoked").map(|v| v == "true"),
            names,
            covers_target,
            served,
            in_ct,
            sources,
            first_seen,
            last_seen,
        }))
    }

    pub(crate) fn certificate_view(&self, canonical: &str) -> Result<CertificateView> {
        let domain = self.entity_by_value("domain", canonical)?;
        let target_id = domain.as_ref().map(|d| d.id.clone());

        let mut stmt = self.conn.prepare(CERTIFICATES_OF)?;
        let ids = stmt
            .query_map([canonical], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);

        let mut certificates = Vec::new();
        for id in &ids {
            if let Some(summary) = self.certificate_summary(id, target_id.as_deref(), canonical)? {
                certificates.push(summary);
            }
        }
        // Primero los que cubren el dominio consultado; dentro, del que caduca más tarde.
        certificates.sort_by(|a, b| {
            b.covers_target
                .cmp(&a.covers_target)
                .then_with(|| b.not_after.cmp(&a.not_after))
                .then_with(|| a.sha256.cmp(&b.sha256))
        });
        let truncated = certificates.len() > MAX_CERTIFICATES;
        certificates.truncate(MAX_CERTIFICATES);

        let related_domains = self.related_domains(canonical, &ids)?;

        let (tls, runs) = match &target_id {
            Some(target) => {
                let facts = self.facts(target, "tls.")?;
                let chain = self.served_chain(target, canonical)?;
                let runs = self
                    .runs_for(target)?
                    .into_iter()
                    .filter(|r| r.module == "certificate")
                    .collect();
                (TlsView { facts, chain }, runs)
            }
            None => (
                TlsView {
                    facts: Vec::new(),
                    chain: Vec::new(),
                },
                Vec::new(),
            ),
        };

        Ok(CertificateView {
            domain,
            certificates,
            truncated,
            related_domains,
            tls,
            runs,
        })
    }

    fn related_domains(&self, canonical: &str, cert_ids: &[String]) -> Result<Vec<RelatedDomain>> {
        let own = registrable_domain(canonical);
        let mut stmt = self.conn.prepare(
            "SELECT d.id, d.display_value, d.canonical_value FROM relationship r
             JOIN entity d ON d.id = r.to_id AND d.kind = 'domain'
             WHERE r.from_id = ?1 AND r.kind IN ('covers', 'covers_wildcard')
               AND r.status <> 'refuted'",
        )?;
        let mut related: BTreeMap<String, RelatedDomain> = BTreeMap::new();
        for cert in cert_ids {
            let rows = stmt.query_map([cert], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            let mut in_this_cert = std::collections::BTreeSet::new();
            for row in rows {
                let (id, value, name) = row?;
                if registrable_domain(&name) == own || !in_this_cert.insert(id.clone()) {
                    continue;
                }
                related
                    .entry(name)
                    .or_insert_with(|| RelatedDomain {
                        entity_id: id,
                        value,
                        certificates: 0,
                    })
                    .certificates += 1;
            }
        }
        Ok(related.into_values().collect())
    }

    /// Cadena del certificado servido más reciente, siguiendo `signed_by`.
    fn served_chain(&self, target_id: &str, canonical: &str) -> Result<Vec<CertificateSummary>> {
        let leaf: Option<String> = self
            .conn
            .query_row(
                "SELECT o.object_id FROM observation o
                 WHERE o.subject_id = ?1 AND o.predicate = 'tls.certificate'
                 ORDER BY o.observed_at DESC LIMIT 1",
                [target_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let mut chain = Vec::new();
        let mut current = leaf;
        while let Some(id) = current {
            if chain.len() >= MAX_CHAIN
                || chain.iter().any(|c: &CertificateSummary| c.entity_id == id)
            {
                break;
            }
            let Some(summary) = self.certificate_summary(&id, Some(target_id), canonical)? else {
                break;
            };
            chain.push(summary);
            current = self
                .conn
                .query_row(
                    "SELECT o.object_id FROM observation o
                     WHERE o.subject_id = ?1 AND o.predicate = 'cert.signed_by'
                     ORDER BY o.observed_at DESC LIMIT 1",
                    [&id],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
        }
        Ok(chain)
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

    const CT: SourceInfo = SourceInfo {
        id: "certspotter",
        name: "CertSpotter",
        class: SourceClass::ThirdPartyPassive,
        reliability: Reliability::B,
        independence_group: "ct",
        url: "",
    };
    const TLS: SourceInfo = SourceInfo {
        id: "tls",
        name: "TLS",
        class: SourceClass::TargetDirect,
        reliability: Reliability::A,
        independence_group: "tls",
        url: "",
    };
    const SAN: Predicate = Predicate::new("cert.san", Some("covers"));
    const WILDCARD: Predicate = Predicate::new("cert.san_wildcard", Some("covers_wildcard"));
    const NOT_AFTER: Predicate = Predicate::new("cert.not_after", None);
    const REVOKED: Predicate = Predicate::new("cert.revoked", None);
    const SERVES: Predicate = Predicate::new("tls.certificate", Some("serves_certificate"));
    const SIGNED_BY: Predicate = Predicate::new("cert.signed_by", Some("signed_by"));

    fn cert(n: char) -> EntityRef {
        EntityRef::certificate(&n.to_string().repeat(64), Some("test")).unwrap()
    }
    fn domain(name: &str) -> ObservationObject {
        ObservationObject::Entity(EntityRef::domain(name).unwrap())
    }
    fn lit(v: &str) -> ObservationObject {
        ObservationObject::Literal(v.into())
    }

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
                body: b"{}".to_vec(),
            }],
            observations: obs
                .into_iter()
                .map(|(subject, predicate, object)| ObservationDraft {
                    subject,
                    predicate,
                    object,
                    observed_at: "2026-12-01T10:00:00.000Z".into(),
                    method: "test",
                    credibility: Credibility::CONFIRMED,
                    transformations: vec![],
                    qualifiers: json!({}),
                    artifact: Some(0),
                })
                .collect(),
            warnings: vec![],
            notes: vec![],
        }
    }

    #[test]
    fn certificate_view_collects_inventory_served_chain_and_pivots() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let id = ws
            .create(&NewInvestigation {
                name: "Certs".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Active,
            })
            .unwrap()
            .id;
        let target = EntityRef::domain("example.com").unwrap();
        let run = ws
            .begin_run(id, "certificate", &target, &json!({}))
            .unwrap();
        let (a, b, c, other) = (cert('a'), cert('b'), cert('c'), cert('d'));

        ws.ingest(
            id,
            run,
            &outcome(
                CT,
                vec![
                    // a: cubre el dominio y un dominio de otra organización.
                    (a.clone(), SAN, domain("example.com")),
                    (a.clone(), SAN, domain("example.org")),
                    (a.clone(), NOT_AFTER, lit("2027-01-01T00:00:00Z")),
                    (a.clone(), REVOKED, lit("false")),
                    // b: solo un subdominio, por comodín.
                    (b.clone(), WILDCARD, domain("api.example.com")),
                    (b.clone(), NOT_AFTER, lit("2028-01-01T00:00:00Z")),
                    // Certificado de otro dominio: no aparece.
                    (other, SAN, domain("badexample.com")),
                ],
            ),
        )
        .unwrap();
        ws.ingest(
            id,
            run,
            &outcome(
                TLS,
                vec![
                    (target.clone(), SERVES, ObservationObject::Entity(a.clone())),
                    (a.clone(), SAN, domain("example.com")),
                    (a, SIGNED_BY, ObservationObject::Entity(c.clone())),
                    (c, NOT_AFTER, lit("2030-01-01T00:00:00Z")),
                    (target, Predicate::new("tls.protocol", None), lit("TLSv1.3")),
                ],
            ),
        )
        .unwrap();

        let view = ws.certificate_view(id, "example.com").unwrap();
        assert_eq!(view.certificates.len(), 2);
        let first = &view.certificates[0];
        assert!(first.covers_target && first.served && first.in_ct);
        assert_eq!(first.revoked, Some(false));
        assert_eq!(first.names, ["example.com", "example.org"]);
        assert_eq!(first.sources, ["CertSpotter", "TLS"]);
        let second = &view.certificates[1];
        assert!(!second.covers_target && !second.served);
        assert_eq!(second.names, ["*.api.example.com"]);

        assert_eq!(view.related_domains.len(), 1);
        assert_eq!(view.related_domains[0].value, "example.org");

        assert_eq!(view.tls.chain.len(), 2);
        assert_eq!(
            view.tls.chain[1].not_after.as_deref(),
            Some("2030-01-01T00:00:00Z")
        );
        assert!(!view.tls.chain[1].in_ct);
        assert!(view.tls.facts.iter().any(|f| f.value == "TLSv1.3"));
        assert_eq!(view.runs.len(), 1);

        // Un subdominio cubierto por el comodín ve el certificado b como propio.
        let api = ws.certificate_view(id, "www.api.example.com").unwrap();
        assert_eq!(api.domain, None);
        assert_eq!(api.certificates.len(), 1);
        assert!(api.certificates[0].covers_target);
        // Pero no dos niveles por debajo.
        let deep = ws.certificate_view(id, "a.b.api.example.com").unwrap();
        assert!(deep.certificates.is_empty());
    }
}
