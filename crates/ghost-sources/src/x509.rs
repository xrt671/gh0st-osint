//! Lectura de certificados X.509 (DER) y su traducción a observaciones.
//!
//! Lo comparten todas las fuentes de certificados (logs de CT y handshake TLS): un mismo
//! certificado produce siempre la misma entidad (huella SHA-256 del DER) y los mismos hechos,
//! venga de donde venga. El parseo es local, sin red.
//!
//! El contenido de un certificado está firmado por la CA emisora: sus campos se registran con
//! credibilidad «confirmada». Que el certificado exista no implica que se use hoy.

use std::net::IpAddr;

use ghost_core::EntityRef;
use ghost_core::provenance::{Credibility, ObservationDraft, ObservationObject, Predicate};
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use crate::SourceError;

/// Nombres del SAN (`dNSName`): el certificado es válido para ese nombre.
pub const SAN: Predicate = Predicate::new("cert.san", Some("covers"));
/// Comodín del SAN (`*.example.com`): válido para los subdominios directos del nombre.
pub const SAN_WILDCARD: Predicate = Predicate::new("cert.san_wildcard", Some("covers_wildcard"));
/// Direcciones IP del SAN.
pub const SAN_IP: Predicate = Predicate::new("cert.san_ip", Some("covers"));
/// Organización de la CA emisora (campo O del emisor, o CN si no hay O).
pub const ISSUER_ORG: Predicate = Predicate::new("cert.issuer_org", Some("issued_by"));
/// Organización titular (solo en certificados OV/EV, que la CA ha verificado).
pub const SUBJECT_ORG: Predicate = Predicate::new("cert.subject_org", Some("issued_to"));
pub const SUBJECT: Predicate = Predicate::new("cert.subject", None);
pub const ISSUER: Predicate = Predicate::new("cert.issuer", None);
pub const SERIAL: Predicate = Predicate::new("cert.serial", None);
pub const NOT_BEFORE: Predicate = Predicate::new("cert.not_before", None);
pub const NOT_AFTER: Predicate = Predicate::new("cert.not_after", None);
pub const PUBLIC_KEY: Predicate = Predicate::new("cert.public_key", None);
pub const SIGNATURE: Predicate = Predicate::new("cert.signature_algorithm", None);
/// Nivel de validación según la política CA/Browser Forum: `dv`, `ov`, `iv`, `ev`.
pub const VALIDATION: Predicate = Predicate::new("cert.validation", None);
/// `leaf`, `ca` o `precertificate`.
pub const KIND: Predicate = Predicate::new("cert.kind", None);
pub const SHA1: Predicate = Predicate::new("cert.sha1", None);
/// Estado de revocación según el monitor de CT que lo indexa (no es una consulta OCSP).
pub const REVOKED: Predicate = Predicate::new("cert.revoked", None);

/// Cuántos nombres del SAN se registran como máximo por certificado (los hay con miles).
pub const MAX_SAN: usize = 500;

const OID_PRECERT_POISON: &str = "1.3.6.1.4.1.11129.2.4.3";

/// Campos de un certificado ya leídos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCertificate {
    pub sha256: String,
    pub sha1: String,
    pub subject: String,
    pub subject_cn: Option<String>,
    pub subject_org: Option<String>,
    pub issuer: String,
    pub issuer_cn: Option<String>,
    pub issuer_org: Option<String>,
    /// Número de serie en hexadecimal (minúsculas, sin separadores).
    pub serial: String,
    /// RFC 3339 (UTC).
    pub not_before: String,
    pub not_after: String,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    /// `RSA 2048`, `EC P-256`, `Ed25519`…
    pub public_key: String,
    pub signature_algorithm: String,
    pub validation: Option<&'static str>,
    pub is_ca: bool,
    pub precertificate: bool,
    pub self_signed: bool,
}

impl ParsedCertificate {
    pub fn kind(&self) -> &'static str {
        if self.precertificate {
            "precertificate"
        } else if self.is_ca {
            "ca"
        } else {
            "leaf"
        }
    }

    /// Nombre legible: CN del titular o, si no hay, el primer nombre del SAN.
    pub fn label(&self) -> Option<&str> {
        self.subject_cn
            .as_deref()
            .or_else(|| self.dns_names.first().map(String::as_str))
    }

    pub fn entity(&self) -> Result<EntityRef, SourceError> {
        EntityRef::certificate(&self.sha256, self.label())
            .map_err(|e| SourceError::Parse(format!("huella de certificado: {e}")))
    }
}

/// Lee un certificado DER.
pub fn parse_der(der: &[u8]) -> Result<ParsedCertificate, SourceError> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| SourceError::Parse(format!("certificado X.509 no válido: {e}")))?;
    let subject = cert.subject();
    let issuer = cert.issuer();

    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(dns) => dns_names.push((*dns).to_owned()),
                GeneralName::IPAddress(bytes) => {
                    if let Some(ip) = ip_from_bytes(bytes) {
                        ip_addresses.push(ip);
                    }
                }
                _ => {}
            }
        }
    }

    let mut validation = None;
    let mut precertificate = false;
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == OID_PRECERT_POISON {
            precertificate = true;
        }
        if let ParsedExtension::CertificatePolicies(policies) = ext.parsed_extension() {
            for policy in policies {
                validation = validation.or(match policy.policy_id.to_id_string().as_str() {
                    "2.23.140.1.1" => Some("ev"),
                    "2.23.140.1.2.1" => Some("dv"),
                    "2.23.140.1.2.2" => Some("ov"),
                    "2.23.140.1.2.3" => Some("iv"),
                    _ => None,
                });
            }
        }
    }

    Ok(ParsedCertificate {
        sha256: hex::encode(Sha256::digest(der)),
        sha1: hex::encode(Sha1::digest(der)),
        subject: subject.to_string(),
        subject_cn: first(subject.iter_common_name()),
        subject_org: first(subject.iter_organization()),
        issuer: issuer.to_string(),
        issuer_cn: first(issuer.iter_common_name()),
        issuer_org: first(issuer.iter_organization()),
        serial: hex::encode(cert.raw_serial()),
        not_before: rfc3339(cert.validity().not_before.to_datetime()),
        not_after: rfc3339(cert.validity().not_after.to_datetime()),
        dns_names,
        ip_addresses,
        public_key: describe_key(&cert),
        signature_algorithm: signature_name(&cert.signature_algorithm.algorithm.to_id_string()),
        validation,
        is_ca: cert.is_ca(),
        precertificate,
        self_signed: subject.as_raw() == issuer.as_raw(),
    })
}

/// Lee los certificados de un texto PEM (uno o varios bloques `CERTIFICATE`).
pub fn parse_pem_chain(pem: &[u8]) -> Result<Vec<Vec<u8>>, SourceError> {
    let mut out = Vec::new();
    for block in x509_parser::pem::Pem::iter_from_buffer(pem) {
        let block = block.map_err(|e| SourceError::Parse(format!("PEM no válido: {e}")))?;
        if block.label == "CERTIFICATE" {
            out.push(block.contents);
        }
    }
    if out.is_empty() {
        return Err(SourceError::Parse("el PEM no contiene certificados".into()));
    }
    Ok(out)
}

/// Codifica DER como PEM (para guardar artefactos legibles).
pub fn to_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

/// Primer valor no vacío de un atributo del nombre (CN, O…).
fn first<'a, 'b: 'a>(
    mut iter: impl Iterator<Item = &'a x509_parser::x509::AttributeTypeAndValue<'b>>,
) -> Option<String> {
    iter.find_map(|a| a.as_str().ok().map(|s| s.trim().to_owned()))
        .filter(|s| !s.is_empty())
}

fn rfc3339(value: time::OffsetDateTime) -> String {
    value
        .format(&Rfc3339)
        .unwrap_or_else(|_| value.unix_timestamp().to_string())
}

fn ip_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
        _ => None,
    }
}

fn describe_key(cert: &X509Certificate<'_>) -> String {
    let spki = cert.public_key();
    let algorithm = spki.algorithm.algorithm.to_id_string();
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => format!("RSA {}", rsa.key_size()),
        Ok(PublicKey::EC(_)) => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|oid| oid.to_id_string());
            match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => "EC P-256".into(),
                Some("1.3.132.0.34") => "EC P-384".into(),
                Some("1.3.132.0.35") => "EC P-521".into(),
                Some(other) => format!("EC {other}"),
                None => "EC".into(),
            }
        }
        _ => match algorithm.as_str() {
            "1.3.101.112" => "Ed25519".into(),
            "1.3.101.113" => "Ed448".into(),
            other => other.to_owned(),
        },
    }
}

fn signature_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        other => return other.to_owned(),
    }
    .to_owned()
}

/// Nombres del SAN descartados al convertirlos en entidades.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Discarded {
    /// No son nombres de dominio válidos (nombres internos, sufijos públicos…).
    pub invalid: usize,
    /// Superan `MAX_SAN`.
    pub over_limit: usize,
}

/// Contexto común de las observaciones de un certificado.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub observed_at: &'a str,
    pub method: &'static str,
    pub artifact: Option<usize>,
}

/// Observaciones que describen un certificado (sujeto = el certificado).
pub fn observations(
    cert: &ParsedCertificate,
    entity: &EntityRef,
    ctx: Context<'_>,
) -> (Vec<ObservationDraft>, Discarded) {
    let mut out = Vec::new();
    let mut discarded = Discarded::default();
    let draft =
        |predicate: Predicate, object: ObservationObject, transformations: Vec<&'static str>| {
            ObservationDraft {
                subject: entity.clone(),
                predicate,
                object,
                observed_at: ctx.observed_at.to_owned(),
                method: ctx.method,
                credibility: Credibility::CONFIRMED,
                transformations,
                qualifiers: json!({}),
                artifact: ctx.artifact,
            }
        };
    let literal = |value: &str| ObservationObject::Literal(value.to_owned());

    out.push(draft(SUBJECT, literal(&cert.subject), vec!["x509-parse"]));
    out.push(draft(ISSUER, literal(&cert.issuer), vec!["x509-parse"]));
    out.push(draft(
        SERIAL,
        literal(&cert.serial),
        vec!["x509-parse", "hex"],
    ));
    out.push(draft(
        NOT_BEFORE,
        literal(&cert.not_before),
        vec!["x509-parse"],
    ));
    out.push(draft(
        NOT_AFTER,
        literal(&cert.not_after),
        vec!["x509-parse"],
    ));
    out.push(draft(
        PUBLIC_KEY,
        literal(&cert.public_key),
        vec!["x509-parse"],
    ));
    out.push(draft(
        SIGNATURE,
        literal(&cert.signature_algorithm),
        vec!["x509-parse"],
    ));
    out.push(draft(KIND, literal(cert.kind()), vec!["x509-parse"]));
    out.push(draft(SHA1, literal(&cert.sha1), vec!["sha1"]));
    if let Some(level) = cert.validation {
        out.push(draft(
            VALIDATION,
            literal(level),
            vec!["x509-parse", "cabf-policy"],
        ));
    }

    let issuer_name = cert.issuer_org.as_deref().or(cert.issuer_cn.as_deref());
    if let Some(org) = issuer_name.and_then(|n| EntityRef::organization(n).ok()) {
        let mut obs = draft(
            ISSUER_ORG,
            ObservationObject::Entity(org),
            vec!["x509-parse"],
        );
        obs.qualifiers = json!({ "issuerCn": cert.issuer_cn, "field": if cert.issuer_org.is_some() { "O" } else { "CN" } });
        out.push(obs);
    }
    // El O del titular solo significa algo si la CA lo verificó (OV/EV/IV) o es una CA.
    if (matches!(cert.validation, Some("ov" | "ev" | "iv")) || cert.is_ca)
        && let Some(org) = cert
            .subject_org
            .as_deref()
            .and_then(|n| EntityRef::organization(n).ok())
    {
        out.push(draft(
            SUBJECT_ORG,
            ObservationObject::Entity(org),
            vec!["x509-parse"],
        ));
    }

    let mut seen = std::collections::BTreeSet::new();
    for raw in &cert.dns_names {
        let raw = raw.trim();
        let (wildcard, candidate) = match raw.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, raw),
        };
        let Ok(domain) = EntityRef::domain(candidate) else {
            discarded.invalid += 1;
            continue;
        };
        if !seen.insert((wildcard, domain.canonical().to_owned())) {
            continue;
        }
        if seen.len() > MAX_SAN {
            discarded.over_limit += 1;
            continue;
        }
        let mut transformations = vec!["x509-parse", "name-normalize"];
        if wildcard {
            transformations.push("strip-wildcard");
        }
        let mut obs = draft(
            if wildcard { SAN_WILDCARD } else { SAN },
            ObservationObject::Entity(domain),
            transformations,
        );
        obs.qualifiers = json!({ "san": raw });
        out.push(obs);
    }
    for ip in &cert.ip_addresses {
        out.push(draft(
            SAN_IP,
            ObservationObject::Entity(EntityRef::from_ip(*ip)),
            vec!["x509-parse"],
        ));
    }
    (out, discarded)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Certificado real de example.com (Sectigo OV, 2025-12), tal como lo devuelve CertSpotter.
    pub(crate) const EXAMPLE_DER_B64: &str = include_str!("../tests/fixtures/example-com.b64");

    pub(crate) fn example_der() -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(EXAMPLE_DER_B64.trim())
            .unwrap()
    }

    #[test]
    fn parses_a_real_certificate() {
        let cert = parse_der(&example_der()).unwrap();
        assert_eq!(
            cert.sha256,
            "a42a79d123e9de1dfa6cfcb054454dbac0405997ebc05054a4d11a5d7a33952d"
        );
        assert_eq!(cert.subject_cn.as_deref(), Some("example.com"));
        assert_eq!(cert.issuer_org.as_deref(), Some("Sectigo Limited"));
        assert_eq!(cert.not_before, "2025-12-02T00:00:00Z");
        assert_eq!(cert.not_after, "2026-12-02T23:59:59Z");
        assert_eq!(cert.public_key, "RSA 2048");
        assert_eq!(cert.signature_algorithm, "sha256WithRSAEncryption");
        assert_eq!(cert.validation, Some("ov"));
        assert_eq!(cert.kind(), "leaf");
        assert!(!cert.self_signed);
        assert_eq!(cert.dns_names.len(), 8);
        assert!(cert.dns_names.contains(&"www.example.org".to_owned()));
        assert_eq!(cert.serial, "531e16f0f28235b65cc7cd35a5f0710b");
    }

    #[test]
    fn observations_link_names_issuer_and_owner() {
        let cert = parse_der(&example_der()).unwrap();
        let entity = cert.entity().unwrap();
        assert_eq!(entity.display(), "example.com · a42a79d123e9");
        let (obs, discarded) = observations(
            &cert,
            &entity,
            Context {
                observed_at: "t",
                method: "test",
                artifact: Some(0),
            },
        );
        assert_eq!(discarded, Discarded::default());
        let covers: Vec<_> = obs
            .iter()
            .filter(|o| o.predicate == SAN)
            .map(|o| match &o.object {
                ObservationObject::Entity(e) => e.canonical().to_owned(),
                ObservationObject::Literal(v) => v.clone(),
            })
            .collect();
        assert_eq!(covers.len(), 8);
        assert!(covers.contains(&"example.edu".to_owned()));
        let org = |p: Predicate| {
            obs.iter()
                .find(|o| o.predicate == p)
                .and_then(|o| match &o.object {
                    ObservationObject::Entity(e) => Some(e.display().to_owned()),
                    ObservationObject::Literal(_) => None,
                })
        };
        assert_eq!(org(ISSUER_ORG).as_deref(), Some("Sectigo Limited"));
        assert_eq!(
            org(SUBJECT_ORG).as_deref(),
            Some("Internet Corporation For Assigned Names and Numbers")
        );
        assert!(obs.iter().all(|o| o.credibility == Credibility::CONFIRMED));
    }

    #[test]
    fn pem_round_trip() {
        let der = example_der();
        let chain = parse_pem_chain(to_pem(&der).as_bytes()).unwrap();
        assert_eq!(chain, vec![der]);
        assert!(parse_pem_chain(b"no pem").is_err());
        assert!(matches!(
            parse_der(b"\x30\x03\x02\x01\x00"),
            Err(SourceError::Parse(_))
        ));
    }
}
