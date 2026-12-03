//! Lista oficial de nodos de salida de Tor (Tor Project): si una IP es un nodo de salida.
//!
//! - Se descarga la lista completa (`torbulkexitlist`, unos pocos KB) y la comparación es
//!   local: Tor Project no sabe qué IP se comprueba.
//! - Ser nodo de salida no es un veredicto: el tráfico procede de usuarios de Tor, no del
//!   operador del nodo.

use std::net::IpAddr;
use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, Predicate, Reliability, SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net, RequestSpec};
use serde_json::json;

use crate::SourceError;
use crate::threat::{Indicator, Observations};

pub const SOURCE: SourceInfo = SourceInfo {
    id: "tor_exit",
    name: "Tor Project (nodos de salida)",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::A,
    independence_group: "tor",
    url: "https://check.torproject.org",
};

/// `true`/`false`: la IP es un nodo de salida de Tor.
pub const EXIT_NODE: Predicate = Predicate::new("threat.tor.exit_node", None);

const URL: &str = "https://check.torproject.org/torbulkexitlist";
const METHOD: &str = "tor-bulk-exit-list";

/// IPs de la lista (una por línea; se ignoran las que no son IP).
pub fn parse_list(body: &str) -> Vec<IpAddr> {
    body.lines()
        .filter_map(|l| l.trim().parse::<IpAddr>().ok())
        .collect()
}

pub fn build_outcome(
    target: &EntityRef,
    ip: IpAddr,
    list: &[IpAddr],
    artifact: ArtifactDraft,
) -> Result<SourceOutcome, SourceError> {
    if list.is_empty() {
        return Err(SourceError::Parse(
            "la lista de nodos de salida de Tor está vacía".into(),
        ));
    }
    let mut obs = Observations::new(target, &artifact.fetched_at, METHOD);
    let exit = list.contains(&ip);
    obs.literal(
        EXIT_NODE,
        exit.to_string(),
        json!({ "listSize": list.len() }),
        0,
    );
    for o in &mut obs.items {
        o.credibility = Credibility::CONFIRMED;
    }
    Ok(SourceOutcome {
        source: SOURCE,
        artifacts: vec![artifact],
        observations: obs.items,
        warnings: Vec::new(),
        notes: Vec::new(),
    })
}

pub async fn collect(
    net: &Net,
    target: &EntityRef,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let Some(Indicator::Ip(ip)) = Indicator::from_entity(target) else {
        return Err(SourceError::Unsupported(ghost_core::tr!(
            "la lista de Tor solo admite direcciones IP",
            "the Tor list only supports IP addresses"
        )));
    };
    let spec = RequestSpec {
        accept: "text/plain",
        max_bytes: 2 * 1024 * 1024,
        min_interval: Duration::from_secs(1),
        ..RequestSpec::get("tor_exit", URL)
    };
    let fetched = net.fetch(&spec, cancel).await?;
    let list = parse_list(&String::from_utf8_lossy(&fetched.body));
    let artifact = ArtifactDraft {
        fetched_at: fetched.fetched_at,
        request_summary: format!("GET {URL}"),
        media_type: "text/plain".into(),
        body: fetched.body,
    };
    build_outcome(target, ip, &list, artifact)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ghost_core::provenance::ObservationObject;

    use super::*;

    #[test]
    fn membership_is_checked_locally() {
        let list = parse_list("198.51.100.7\n# comentario\n\n203.0.113.1\n");
        assert_eq!(list.len(), 2);
        let artifact = ArtifactDraft {
            fetched_at: "2026-12-01T10:00:00Z".into(),
            request_summary: format!("GET {URL}"),
            media_type: "text/plain".into(),
            body: vec![],
        };
        let target = EntityRef::ip("198.51.100.7").unwrap();
        let ip = "198.51.100.7".parse().unwrap();
        let outcome = build_outcome(&target, ip, &list, artifact.clone()).unwrap();
        assert_eq!(
            outcome.observations[0].object,
            ObservationObject::Literal("true".into())
        );
        let other = "192.0.2.1".parse().unwrap();
        let outcome = build_outcome(&target, other, &list, artifact.clone()).unwrap();
        assert_eq!(
            outcome.observations[0].object,
            ObservationObject::Literal("false".into())
        );
        assert!(build_outcome(&target, ip, &[], artifact).is_err());
    }
}
