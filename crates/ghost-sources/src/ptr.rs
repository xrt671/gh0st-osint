//! DNS inverso (PTR) de una IP, con confirmación directa (FCrDNS): el nombre devuelto se
//! resuelve de nuevo y solo se da por confirmado si apunta a la misma IP.
//!
//! Las consultas pasan por el resolvedor DoH: el servidor autoritativo del bloque (el titular
//! de la IP) ve la consulta del resolvedor, no la del investigador.

use std::net::IpAddr;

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
    id: "dns_ptr",
    name: "DNS inverso (DoH)",
    class: SourceClass::TargetIndirect,
    reliability: Reliability::B,
    independence_group: "dns",
    url: "",
};

/// La IP tiene como nombre inverso el dominio.
pub const PTR: Predicate = Predicate::new("dns.ptr", Some("ptr_to"));

const METHOD: &str = "dns-ptr-fcrdns";
/// Un PTR con muchos nombres es raro; se confirman como mucho estos.
const MAX_NAMES: usize = 5;

/// Nombre de la consulta inversa (`8.8.8.8` → `8.8.8.8.in-addr.arpa` invertido).
pub fn reverse_name(ip: IpAddr) -> String {
    let suffix = match ip {
        IpAddr::V4(_) => "in-addr.arpa",
        IpAddr::V6(_) => "ip6.arpa",
    };
    format!("{}.{suffix}", crate::reverse_labels(ip))
}

fn artifact(answer: &DnsAnswer) -> ArtifactDraft {
    ArtifactDraft {
        fetched_at: answer.fetched_at.clone(),
        request_summary: format!(
            "POST {} {} {}",
            answer.resolver,
            answer.query_name,
            answer.kind.as_str()
        ),
        media_type: "application/dns-message".into(),
        body: answer.wire.clone(),
    }
}

pub async fn collect(
    net: &Net,
    ip: IpAddr,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let answer = net
        .dns_query(&reverse_name(ip), RecordKind::Ptr, cancel)
        .await?;
    let mut outcome = SourceOutcome {
        source: SOURCE,
        artifacts: vec![artifact(&answer)],
        observations: Vec::new(),
        warnings: Vec::new(),
        notes: Vec::new(),
    };
    if answer.records.is_empty() {
        outcome
            .notes
            .push(format!("{ip} no tiene nombre inverso (PTR)."));
        return Ok(outcome);
    }
    let subject = EntityRef::from_ip(ip);
    let forward_kind = match ip {
        IpAddr::V4(_) => RecordKind::A,
        IpAddr::V6(_) => RecordKind::Aaaa,
    };
    for record in answer.records.iter().take(MAX_NAMES) {
        let Ok(host) = EntityRef::domain(&record.value) else {
            outcome.notes.push(ghost_core::tr!(
                "Nombre inverso no válido como dominio: «{}».",
                "Reverse name is not a valid domain: “{}”.",
                crate::excerpt(&record.value, 80)
            ));
            continue;
        };
        // Confirmación directa: el nombre debe resolver a la misma IP.
        let forward = match net.dns_query(host.canonical(), forward_kind, cancel).await {
            Ok(forward) => Some(forward),
            Err(NetError::Cancelled) => return Err(SourceError::Net(NetError::Cancelled)),
            Err(error) => {
                outcome.warnings.push(ghost_core::tr!(
                    "No se pudo confirmar {}: {error}",
                    "Could not confirm {}: {error}",
                    host.canonical()
                ));
                None
            }
        };
        let confirmed = forward.as_ref().is_some_and(|f| {
            f.records
                .iter()
                .any(|r| r.value.parse::<IpAddr>().is_ok_and(|a| a == ip))
        });
        outcome.observations.push(ObservationDraft {
            subject: subject.clone(),
            predicate: PTR,
            object: ObservationObject::Entity(host.clone()),
            observed_at: answer.fetched_at.clone(),
            method: METHOD,
            credibility: if confirmed {
                Credibility::CONFIRMED
            } else {
                Credibility::POSSIBLE
            },
            transformations: vec!["dns-wire-decode", "name-normalize"],
            qualifiers: json!({ "ttl": record.ttl, "forwardConfirmed": confirmed }),
            artifact: Some(0),
        });
        if let Some(forward) = forward {
            let index = outcome.artifacts.len();
            outcome.artifacts.push(artifact(&forward));
            if confirmed {
                // La resolución directa es un hecho DNS más: el nombre resuelve a la IP.
                outcome.observations.push(ObservationDraft {
                    subject: host,
                    predicate: match forward_kind {
                        RecordKind::Aaaa => Predicate::DNS_AAAA,
                        _ => Predicate::DNS_A,
                    },
                    object: ObservationObject::Entity(subject.clone()),
                    observed_at: forward.fetched_at.clone(),
                    method: METHOD,
                    credibility: Credibility::PROBABLE,
                    transformations: vec!["dns-wire-decode"],
                    qualifiers: json!({}),
                    artifact: Some(index),
                });
            } else {
                outcome.notes.push(ghost_core::tr!(
                    "{} no resuelve de vuelta a {ip}: el nombre inverso no está confirmado.",
                    "{} does not resolve back to {ip}: the reverse name is not confirmed.",
                    forward.query_name
                ));
            }
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_reverse_names() {
        assert_eq!(
            reverse_name("192.0.2.10".parse().unwrap()),
            "10.2.0.192.in-addr.arpa"
        );
        assert_eq!(
            reverse_name("2001:db8::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }
}
