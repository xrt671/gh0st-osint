//! Vistas de lectura del módulo IP Intelligence.

use std::net::IpAddr;

use ghost_core::ip::ip_scope;
use rusqlite::params;
use serde::Serialize;

use crate::error::Result;
use crate::file::InvestigationFile;
use crate::views::{EntitySummary, FactView, RunView};

/// Una entidad enlazada (bloque, AS) con el hecho que la enlaza y sus propios datos.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct LinkedEntityView {
    /// Hecho `IP → entidad` (con su estado, confianza y fuentes).
    pub link: FactView,
    /// Datos de la entidad enlazada (nombre, país, titular…).
    pub details: Vec<FactView>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct IpView {
    pub ip: Option<EntitySummary>,
    /// `public`, `private`, `documentation`…
    pub scope: String,
    /// Bloques del registro (RIR) y prefijos BGP que la contienen.
    pub netblocks: Vec<LinkedEntityView>,
    /// Sistemas autónomos que la anuncian.
    pub asns: Vec<LinkedEntityView>,
    pub reverse_dns: Vec<FactView>,
    pub geolocation: Vec<FactView>,
    /// Dominios de la investigación que resuelven a esta IP.
    pub domains: Vec<FactView>,
    pub runs: Vec<RunView>,
}

/// IP conocida en la investigación (p. ej. por el DNS de un dominio), candidata a investigar.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct IpCandidate {
    pub entity_id: String,
    pub value: String,
    pub scope: String,
    /// Dominios que resuelven a ella (como mucho unos pocos, para la lista).
    pub domains: Vec<String>,
    pub domain_count: u32,
    /// Veces que se ha investigado con el módulo IP.
    pub runs: u32,
    pub last_run_at: Option<String>,
}

const MAX_CANDIDATE_DOMAINS: usize = 3;

fn scope_of(value: &str) -> String {
    value
        .parse::<IpAddr>()
        .map_or("invalid", |ip| ip_scope(ip).as_str())
        .to_owned()
}

impl InvestigationFile {
    fn linked(
        &self,
        ip_id: &str,
        link_prefix: &str,
        detail_prefixes: &[&str],
    ) -> Result<Vec<LinkedEntityView>> {
        let mut out = Vec::new();
        for link in self.facts(ip_id, link_prefix)? {
            let Some(target) = link.object_entity_id.clone() else {
                continue;
            };
            let mut details = Vec::new();
            for prefix in detail_prefixes {
                details.extend(self.facts(&target, prefix)?);
            }
            out.push(LinkedEntityView { link, details });
        }
        Ok(out)
    }

    pub(crate) fn ip_view(&self, canonical: &str) -> Result<IpView> {
        let scope = scope_of(canonical);
        let Some(ip) = self.entity_by_value("ip", canonical)? else {
            return Ok(IpView {
                ip: None,
                scope,
                netblocks: Vec::new(),
                asns: Vec::new(),
                reverse_dns: Vec::new(),
                geolocation: Vec::new(),
                domains: Vec::new(),
                runs: Vec::new(),
            });
        };
        let mut netblocks = self.linked(&ip.id, "rir.netblock", &["rir.", "bgp."])?;
        netblocks.extend(self.linked(&ip.id, "bgp.prefix", &["rir.", "bgp."])?);
        // Si RIR y BGP coinciden en el bloque, se muestra una vez (el hecho del RIR).
        let mut seen = std::collections::BTreeSet::new();
        netblocks.retain(|n| seen.insert(n.link.object_entity_id.clone()));
        let asns = self.linked(&ip.id, "bgp.origin", &["asn."])?;

        let mut stmt = self.conn.prepare(
            "SELECT o.predicate, e.display_value, e.id, min(o.observed_at), max(o.observed_at),
                    count(*), group_concat(DISTINCT coalesce(s.name, o.source_id)), o.qualifiers,
                    max(rel.status), max(rel.confidence)
             FROM observation o
             JOIN entity e ON e.id = o.subject_id
             LEFT JOIN source s ON s.id = o.source_id
             LEFT JOIN relationship_support rs ON rs.observation_id = o.id
             LEFT JOIN relationship rel ON rel.id = rs.relationship_id
             WHERE o.object_id = ?1 AND o.predicate IN ('dns.a', 'dns.aaaa')
             GROUP BY e.id
             ORDER BY e.canonical_value",
        )?;
        let domains = stmt
            .query_map([&ip.id], |r| {
                Ok(FactView {
                    predicate: r.get(0)?,
                    value: r.get(1)?,
                    object_entity_id: r.get(2)?,
                    first_seen: r.get(3)?,
                    last_seen: r.get(4)?,
                    observations: crate::views::count(r.get(5)?),
                    sources: crate::views::split_list(r.get(6)?),
                    qualifiers: r.get(7)?,
                    current: true,
                    status: r.get(8)?,
                    confidence: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(IpView {
            reverse_dns: self.facts(&ip.id, "dns.ptr")?,
            geolocation: self.facts(&ip.id, "geo.")?,
            runs: self.runs_for(&ip.id)?,
            ip: Some(ip),
            scope,
            netblocks,
            asns,
            domains,
        })
    }

    pub(crate) fn ip_candidates(&self) -> Result<Vec<IpCandidate>> {
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.display_value,
                    (SELECT group_concat(d, char(31)) FROM (
                        SELECT DISTINCT d.display_value AS d FROM relationship r
                        JOIN entity d ON d.id = r.from_id
                        WHERE r.to_id = e.id AND r.kind = 'resolves_to' AND r.status <> 'refuted'
                        ORDER BY d.canonical_value)),
                    (SELECT count(DISTINCT r.from_id) FROM relationship r
                     WHERE r.to_id = e.id AND r.kind = 'resolves_to' AND r.status <> 'refuted'),
                    (SELECT count(*) FROM collection_run c
                     WHERE c.input_entity_id = e.id AND c.module = 'ip'),
                    (SELECT max(c.started_at) FROM collection_run c
                     WHERE c.input_entity_id = e.id AND c.module = 'ip')
             FROM entity e WHERE e.kind = 'ip'
             ORDER BY e.canonical_value",
        )?;
        let rows = stmt.query_map(params![], |r| {
            let value: String = r.get(1)?;
            let domains: Option<String> = r.get(2)?;
            Ok(IpCandidate {
                entity_id: r.get(0)?,
                scope: scope_of(&value),
                value,
                domains: domains
                    .map(|d| {
                        d.split('\u{1f}')
                            .take(MAX_CANDIDATE_DOMAINS)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                domain_count: crate::views::count(r.get(3)?),
                runs: crate::views::count(r.get(4)?),
                last_run_at: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use ghost_core::ip::Cidr;
    use ghost_core::provenance::{
        ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
        SourceInfo, SourceOutcome,
    };
    use ghost_core::{EntityRef, NewInvestigation, OpsecProfile, SourceClass};
    use serde_json::json;

    use crate::Workspace;

    const RIR: SourceInfo = SourceInfo {
        id: "rir",
        name: "RIR",
        class: SourceClass::ThirdPartyPassive,
        reliability: Reliability::A,
        independence_group: "rir",
        url: "",
    };
    const BGP: SourceInfo = SourceInfo {
        id: "bgp",
        name: "BGP",
        independence_group: "bgp",
        ..RIR
    };
    const DNS: SourceInfo = SourceInfo {
        id: "dns",
        name: "DNS",
        independence_group: "dns",
        ..RIR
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

    #[test]
    fn ip_view_joins_registry_bgp_and_domains() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let id = ws
            .create(&NewInvestigation {
                name: "IP".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Standard,
            })
            .unwrap()
            .id;
        let ip = EntityRef::ip("8.8.8.8").unwrap();
        let other = EntityRef::ip("10.0.0.1").unwrap();
        let block = EntityRef::netblock(Cidr::parse("8.8.8.0/24").unwrap());
        let asn = EntityRef::asn(15_169).unwrap();
        let entity = ObservationObject::Entity;
        let run = ws.begin_run(id, "ip", &ip, &json!({})).unwrap();

        ws.ingest(
            id,
            run,
            &outcome(
                DNS,
                vec![
                    (
                        EntityRef::domain("dns.google").unwrap(),
                        Predicate::DNS_A,
                        entity(ip.clone()),
                    ),
                    (
                        EntityRef::domain("intranet.example.com").unwrap(),
                        Predicate::DNS_A,
                        entity(other),
                    ),
                ],
            ),
        )
        .unwrap();
        ws.ingest(
            id,
            run,
            &outcome(
                RIR,
                vec![
                    (
                        ip.clone(),
                        Predicate::new("rir.netblock", Some("in_netblock")),
                        entity(block.clone()),
                    ),
                    (
                        block.clone(),
                        Predicate::new("rir.name", None),
                        ObservationObject::Literal("GOGL".into()),
                    ),
                ],
            ),
        )
        .unwrap();
        ws.ingest(
            id,
            run,
            &outcome(
                BGP,
                vec![
                    (
                        ip.clone(),
                        Predicate::new("bgp.prefix", Some("in_netblock")),
                        entity(block.clone()),
                    ),
                    (
                        ip.clone(),
                        Predicate::new("bgp.origin", Some("announced_by")),
                        entity(asn.clone()),
                    ),
                    (
                        asn,
                        Predicate::new("asn.name", None),
                        ObservationObject::Literal("GOOGLE".into()),
                    ),
                ],
            ),
        )
        .unwrap();

        let view = ws.ip_view(id, "8.8.8.8").unwrap();
        assert_eq!(view.scope, "public");
        // El mismo bloque por RIR y BGP: una sola fila, corroborada.
        assert_eq!(view.netblocks.len(), 1);
        assert_eq!(
            view.netblocks[0].link.status.as_deref(),
            Some("corroborated")
        );
        assert!(view.netblocks[0].details.iter().any(|d| d.value == "GOGL"));
        assert_eq!(view.asns.len(), 1);
        assert_eq!(view.asns[0].details[0].value, "GOOGLE");
        assert_eq!(view.domains.len(), 1);
        assert_eq!(view.domains[0].value, "dns.google");
        assert_eq!(view.runs.len(), 1);

        let candidates = ws.ip_candidates(id).unwrap();
        let google = candidates.iter().find(|c| c.value == "8.8.8.8").unwrap();
        assert_eq!(google.domains, ["dns.google"]);
        assert_eq!(google.runs, 1);
        let private = candidates.iter().find(|c| c.value == "10.0.0.1").unwrap();
        assert_eq!(private.scope, "private");
        assert_eq!(private.runs, 0);

        assert_eq!(ws.ip_view(id, "9.9.9.9").unwrap().ip, None);
    }
}
