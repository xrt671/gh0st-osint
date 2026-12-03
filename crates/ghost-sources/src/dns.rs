//! Registros DNS vía DNS sobre HTTPS.

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_net::dns::{DnsAnswer, RecordKind};
use ghost_net::{CancellationToken, Net, NetError};
use serde_json::json;

use crate::SourceError;

pub const SOURCE: SourceInfo = SourceInfo {
    id: "dns",
    name: "DNS (DNS sobre HTTPS)",
    class: SourceClass::TargetIndirect,
    reliability: Reliability::B,
    independence_group: "dns",
    url: "https://www.rfc-editor.org/rfc/rfc8484",
};

const METHOD: &str = "doh-rfc8484";

/// Consulta A, AAAA, CNAME, MX, NS y TXT en paralelo.
pub async fn collect(
    net: &Net,
    domain: &EntityRef,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let name = domain.canonical();
    let q = |kind| net.dns_query(name, kind, cancel);
    let (a, aaaa, cname, mx, ns, txt) = tokio::join!(
        q(RecordKind::A),
        q(RecordKind::Aaaa),
        q(RecordKind::Cname),
        q(RecordKind::Mx),
        q(RecordKind::Ns),
        q(RecordKind::Txt),
    );
    let results = [
        (RecordKind::A, a),
        (RecordKind::Aaaa, aaaa),
        (RecordKind::Cname, cname),
        (RecordKind::Mx, mx),
        (RecordKind::Ns, ns),
        (RecordKind::Txt, txt),
    ];
    build_outcome(domain, results)
}

/// Convierte las respuestas en artefactos y observaciones.
pub fn build_outcome(
    domain: &EntityRef,
    results: [(RecordKind, Result<DnsAnswer, NetError>); 6],
) -> Result<SourceOutcome, SourceError> {
    let mut outcome = SourceOutcome {
        source: SOURCE,
        artifacts: Vec::new(),
        observations: Vec::new(),
        warnings: Vec::new(),
        notes: Vec::new(),
    };
    let mut first_error = None;
    let mut nxdomain = false;

    for (kind, result) in results {
        let answer = match result {
            Ok(answer) => answer,
            Err(NetError::Cancelled) => return Err(SourceError::Net(NetError::Cancelled)),
            Err(error) => {
                outcome.warnings.push(format!("{}: {error}", kind.as_str()));
                first_error.get_or_insert(error);
                continue;
            }
        };
        nxdomain |= answer.is_nxdomain();
        let artifact = outcome.artifacts.len();
        outcome.artifacts.push(ArtifactDraft {
            fetched_at: answer.fetched_at.clone(),
            request_summary: format!(
                "POST {} {} {}",
                answer.resolver,
                answer.query_name,
                kind.as_str()
            ),
            media_type: "application/dns-message".into(),
            body: answer.wire.clone(),
        });

        for record in &answer.records {
            let predicate = match kind {
                RecordKind::A => Predicate::DNS_A,
                RecordKind::Aaaa => Predicate::DNS_AAAA,
                RecordKind::Cname => Predicate::DNS_CNAME,
                RecordKind::Mx => Predicate::DNS_MX,
                RecordKind::Ns => Predicate::DNS_NS,
                RecordKind::Txt => Predicate::DNS_TXT,
                // La resolución inversa es del módulo de IP (`ptr.rs`).
                RecordKind::Ptr => continue,
            };
            let object = match kind {
                RecordKind::A | RecordKind::Aaaa => {
                    EntityRef::ip(&record.value).map(ObservationObject::Entity)
                }
                RecordKind::Txt => Ok(ObservationObject::Literal(record.value.clone())),
                // MX nulo (RFC 7505): el dominio declara que no acepta correo.
                RecordKind::Mx if record.value.is_empty() => {
                    Ok(ObservationObject::Literal(".".into()))
                }
                RecordKind::Cname | RecordKind::Mx | RecordKind::Ns | RecordKind::Ptr => {
                    EntityRef::domain(&record.value).map(ObservationObject::Entity)
                }
            };
            let object = match object {
                Ok(object) => object,
                Err(error) => {
                    outcome.warnings.push(ghost_core::tr!(
                        "{}: valor descartado «{}» ({error})",
                        "{}: discarded value “{}” ({error})",
                        kind.as_str(),
                        crate::excerpt(&record.value, 80)
                    ));
                    continue;
                }
            };

            let mut qualifiers = json!({ "ttl": record.ttl });
            if let Some(preference) = record.preference {
                qualifiers["preference"] = json!(preference);
            }
            if record.owner != domain.canonical() {
                qualifiers["owner"] = json!(record.owner);
            }
            outcome.observations.push(ObservationDraft {
                subject: domain.clone(),
                predicate,
                object,
                observed_at: answer.fetched_at.clone(),
                method: METHOD,
                credibility: Credibility::PROBABLE,
                transformations: vec!["dns-wire-decode", "name-normalize"],
                qualifiers,
                artifact: Some(artifact),
            });
        }
    }

    if outcome.artifacts.is_empty() {
        let error = first_error.map_or_else(|| "sin respuesta".to_owned(), |e| e.to_string());
        return Err(SourceError::AllFailed(error));
    }
    if nxdomain {
        outcome.warnings.push(ghost_core::tr!(
            "El dominio no existe en DNS (NXDOMAIN).",
            "The domain does not exist in DNS (NXDOMAIN)."
        ));
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghost_net::dns::DnsRecord;

    fn answer(kind: RecordKind, records: Vec<(&str, Option<u16>)>) -> Result<DnsAnswer, NetError> {
        Ok(DnsAnswer {
            query_name: "example.com".into(),
            kind,
            response_code: "No Error".into(),
            records: records
                .into_iter()
                .map(|(value, preference)| DnsRecord {
                    owner: "example.com".into(),
                    kind,
                    ttl: 300,
                    value: value.into(),
                    preference,
                })
                .collect(),
            wire: vec![0, 1, 2],
            fetched_at: "2026-12-01T00:00:00.000Z".into(),
            resolver: "https://resolver.test/dns-query",
        })
    }

    fn results() -> [(RecordKind, Result<DnsAnswer, NetError>); 6] {
        [
            (
                RecordKind::A,
                answer(RecordKind::A, vec![("192.0.2.1", None)]),
            ),
            (RecordKind::Aaaa, Err(NetError::Timeout)),
            (RecordKind::Cname, answer(RecordKind::Cname, vec![])),
            (
                RecordKind::Mx,
                answer(RecordKind::Mx, vec![("mail.example.com", Some(10))]),
            ),
            (
                RecordKind::Ns,
                answer(RecordKind::Ns, vec![("NS1.Example.net", None)]),
            ),
            (
                RecordKind::Txt,
                answer(RecordKind::Txt, vec![("v=spf1 -all", None)]),
            ),
        ]
    }

    #[test]
    fn builds_observations_and_keeps_partial_failures_visible() {
        let domain = EntityRef::domain("example.com").unwrap();
        let outcome = build_outcome(&domain, results()).unwrap();
        assert_eq!(outcome.artifacts.len(), 5);
        assert_eq!(outcome.observations.len(), 4);
        assert!(outcome.warnings.iter().any(|w| w.starts_with("AAAA")));

        let mx = outcome
            .observations
            .iter()
            .find(|o| o.predicate == Predicate::DNS_MX)
            .unwrap();
        assert_eq!(mx.qualifiers["preference"], 10);
        let ns = outcome
            .observations
            .iter()
            .find(|o| o.predicate == Predicate::DNS_NS)
            .unwrap();
        assert!(
            matches!(&ns.object, ObservationObject::Entity(e) if e.canonical() == "ns1.example.net")
        );
    }

    #[test]
    fn total_failure_is_an_error() {
        let domain = EntityRef::domain("example.com").unwrap();
        let failed = RecordKind::ALL.map(|kind| (kind, Err(NetError::Timeout)));
        assert!(matches!(
            build_outcome(&domain, failed),
            Err(SourceError::AllFailed(_))
        ));
    }

    #[test]
    fn invalid_values_are_reported_not_stored() {
        let domain = EntityRef::domain("example.com").unwrap();
        let mut input = results();
        input[0] = (
            RecordKind::A,
            answer(RecordKind::A, vec![("not-an-ip", None)]),
        );
        let outcome = build_outcome(&domain, input).unwrap();
        assert!(
            outcome
                .observations
                .iter()
                .all(|o| o.predicate != Predicate::DNS_A)
        );
        assert!(outcome.warnings.iter().any(|w| w.contains("not-an-ip")));
    }
}
