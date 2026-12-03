//! Certificado que presenta un servidor, por handshake TLS directo.
//!
//! Contacto directo con el objetivo (clase `TargetDirect`): el servidor ve la IP del
//! investigador (o la del proxy, que aquí no se puede usar y por eso se rechaza). Solo se
//! negocia TLS y se cierra la conexión; no se envía ninguna petición HTTP.
//!
//! El nombre se resuelve por DNS sobre HTTPS (no por el resolvedor del sistema) y se conecta a
//! la primera dirección obtenida.

use std::net::IpAddr;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_net::dns::RecordKind;
use ghost_net::{CancellationToken, Net, TRUST_STORE, TlsHandshake, TlsVerification};
use serde_json::json;

use crate::{SourceError, x509};

pub const SOURCE: SourceInfo = SourceInfo {
    id: "tls",
    name: "Handshake TLS (contacto directo)",
    class: SourceClass::TargetDirect,
    reliability: Reliability::A,
    independence_group: "tls",
    url: "",
};

/// El servidor del dominio presenta este certificado (hoja de la cadena).
pub const SERVES: Predicate = Predicate::new("tls.certificate", Some("serves_certificate"));
/// Un certificado de la cadena está firmado por el siguiente.
pub const SIGNED_BY: Predicate = Predicate::new("cert.signed_by", Some("signed_by"));
pub const PROTOCOL: Predicate = Predicate::new("tls.protocol", None);
pub const CIPHER: Predicate = Predicate::new("tls.cipher", None);
/// `trusted` o el motivo por el que la cadena no es de confianza (`expired`,
/// `name_mismatch`, `unknown_issuer`…).
pub const VERIFICATION: Predicate = Predicate::new("tls.verification", None);

pub const DEFAULT_PORT: u16 = 443;

/// Resuelve el nombre por DoH: A y, si no hay, AAAA.
async fn resolve(net: &Net, name: &str, cancel: &CancellationToken) -> Result<IpAddr, SourceError> {
    for kind in [RecordKind::A, RecordKind::Aaaa] {
        let answer = net.dns_query(name, kind, cancel).await?;
        if answer.is_nxdomain() {
            return Err(SourceError::Unsupported(ghost_core::tr!(
                "{name} no existe en DNS (NXDOMAIN)",
                "{name} does not exist in DNS (NXDOMAIN)"
            )));
        }
        if let Some(ip) = answer
            .records
            .iter()
            .filter(|r| r.kind == kind)
            .find_map(|r| r.value.parse::<IpAddr>().ok())
        {
            return Ok(ip);
        }
    }
    Err(SourceError::Unsupported(ghost_core::tr!(
        "{name} no resuelve a ninguna dirección; no hay servidor al que conectar",
        "{name} resolves to no address; there is no server to connect to"
    )))
}

pub async fn collect(
    net: &Net,
    domain: &EntityRef,
    port: u16,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let host = domain.canonical();
    let ip = resolve(net, host, cancel).await?;
    let handshake = net.tls_handshake(host, ip, port, cancel).await?;
    build_outcome(domain, &handshake)
}

/// Convierte un handshake en observaciones (puro: se prueba sin red).
pub fn build_outcome(
    domain: &EntityRef,
    handshake: &TlsHandshake,
) -> Result<SourceOutcome, SourceError> {
    let parsed: Vec<x509::ParsedCertificate> = handshake
        .chain
        .iter()
        .map(|der| x509::parse_der(der))
        .collect::<Result<_, _>>()?;
    let Some(leaf) = parsed.first() else {
        return Err(SourceError::Parse("cadena vacía".into()));
    };
    let (trusted, code, message) = match &handshake.verification {
        TlsVerification::Trusted => (true, "trusted", String::new()),
        TlsVerification::Untrusted { code, message } => (false, *code, message.clone()),
    };

    let pem: String = handshake
        .chain
        .iter()
        .map(|der| x509::to_pem(der))
        .collect();
    let artifact = json!({
        "host": handshake.host,
        "ip": handshake.ip.to_string(),
        "port": handshake.port,
        "protocol": handshake.protocol,
        "cipherSuite": handshake.cipher_suite,
        "verification": { "trusted": trusted, "code": code, "message": message, "trustStore": TRUST_STORE },
        "chain": parsed.iter().map(|c| json!({
            "sha256": c.sha256, "subject": c.subject, "issuer": c.issuer,
            "notBefore": c.not_before, "notAfter": c.not_after,
        })).collect::<Vec<_>>(),
        "chainTruncated": handshake.chain_truncated,
        "pem": pem,
    });
    let artifacts = vec![ArtifactDraft {
        fetched_at: handshake.fetched_at.clone(),
        request_summary: format!(
            "TLS {}:{} (SNI {}) — solo handshake, sin petición HTTP",
            handshake.ip, handshake.port, handshake.host
        ),
        media_type: "application/json".into(),
        body: serde_json::to_vec_pretty(&artifact).unwrap_or_default(),
    }];

    let ctx = x509::Context {
        observed_at: &handshake.fetched_at,
        method: "tls-handshake",
        artifact: Some(0),
    };
    let fact = |subject: EntityRef, predicate: Predicate, object: ObservationObject, qualifiers| {
        ObservationDraft {
            subject,
            predicate,
            object,
            observed_at: handshake.fetched_at.clone(),
            method: "tls-handshake",
            credibility: Credibility::CONFIRMED,
            transformations: vec![],
            qualifiers,
            artifact: Some(0),
        }
    };
    let endpoint = json!({ "ip": handshake.ip.to_string(), "port": handshake.port });

    let mut observations = Vec::new();
    let mut notes = Vec::new();
    let mut warnings = Vec::new();
    let mut entities = Vec::with_capacity(parsed.len());
    let mut invalid_names = 0;
    for cert in &parsed {
        let entity = cert.entity()?;
        let (obs, discarded) = x509::observations(cert, &entity, ctx);
        invalid_names += discarded.invalid;
        observations.extend(obs);
        entities.push(entity);
    }
    observations.push(fact(
        domain.clone(),
        SERVES,
        ObservationObject::Entity(entities[0].clone()),
        json!({
            "ip": handshake.ip.to_string(), "port": handshake.port,
            "protocol": handshake.protocol, "trusted": trusted, "verification": code,
            "chainLength": parsed.len(),
        }),
    ));
    let mut out_of_order = false;
    for (i, pair) in parsed.windows(2).enumerate() {
        if pair[0].issuer == pair[1].subject {
            observations.push(fact(
                entities[i].clone(),
                SIGNED_BY,
                ObservationObject::Entity(entities[i + 1].clone()),
                json!({ "chainPosition": i }),
            ));
        } else {
            out_of_order = true;
        }
    }
    observations.push(fact(
        domain.clone(),
        PROTOCOL,
        ObservationObject::Literal(handshake.protocol.clone()),
        endpoint.clone(),
    ));
    observations.push(fact(
        domain.clone(),
        CIPHER,
        ObservationObject::Literal(handshake.cipher_suite.clone()),
        endpoint.clone(),
    ));
    observations.push(fact(
        domain.clone(),
        VERIFICATION,
        ObservationObject::Literal(code.to_owned()),
        json!({ "ip": handshake.ip.to_string(), "port": handshake.port,
                "message": message, "trustStore": TRUST_STORE, "leaf": leaf.sha256 }),
    ));

    if out_of_order {
        notes.push(ghost_core::tr!("El servidor envía la cadena desordenada o con certificados que no se encadenan; solo se enlazan los pares consecutivos correctos.", "The server sends the chain out of order or with certificates that do not chain; only correct consecutive pairs are linked."));
    }
    if handshake.chain_truncated {
        warnings.push(ghost_core::tr!(
            "El servidor envió una cadena anormalmente larga; se ha recortado.",
            "The server sent an abnormally long chain; it was cut."
        ));
    }
    if invalid_names > 0 {
        notes.push(ghost_core::tr!("{invalid_names} nombres de los certificados no son dominios públicos válidos y no se han enlazado.", "{invalid_names} certificate names are not valid public domains and were not linked."
        ));
    }
    Ok(SourceOutcome {
        source: SOURCE,
        artifacts,
        observations,
        warnings,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::tests::example_der;

    #[test]
    fn handshake_links_domain_to_served_certificate() {
        let domain = EntityRef::domain("example.com").unwrap();
        let handshake = TlsHandshake {
            host: "example.com".into(),
            ip: "192.0.2.10".parse().unwrap(),
            port: 443,
            protocol: "TLSv1.3".into(),
            cipher_suite: "TLS13_AES_256_GCM_SHA384".into(),
            chain: vec![example_der()],
            chain_truncated: false,
            verification: TlsVerification::Untrusted {
                code: "expired",
                message: "certificate expired".into(),
            },
            fetched_at: "2026-12-01T10:00:00.000Z".into(),
        };
        let outcome = build_outcome(&domain, &handshake).unwrap();
        let serves = outcome
            .observations
            .iter()
            .find(|o| o.predicate == SERVES)
            .unwrap();
        assert_eq!(serves.subject, domain);
        assert!(matches!(&serves.object, ObservationObject::Entity(e)
            if e.canonical() == "a42a79d123e9de1dfa6cfcb054454dbac0405997ebc05054a4d11a5d7a33952d"));
        assert_eq!(serves.qualifiers["trusted"], false);
        let verification = outcome
            .observations
            .iter()
            .find(|o| o.predicate == VERIFICATION)
            .unwrap();
        assert_eq!(
            verification.object,
            ObservationObject::Literal("expired".into())
        );
        let body = String::from_utf8(outcome.artifacts[0].body.clone()).unwrap();
        assert!(body.contains("BEGIN CERTIFICATE"));
        assert!(
            outcome.artifacts[0]
                .request_summary
                .contains("sin petición HTTP")
        );
    }
}
