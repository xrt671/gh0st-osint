//! Procedencia: fuentes, observaciones y confianza (docs/data-model.md).
//!
//! Escala Admiralty (OTAN): fiabilidad de la fuente A–F y credibilidad de la información 1–6.

use serde::{Deserialize, Serialize};

use crate::entity::EntityRef;
use crate::opsec::SourceClass;

/// Fiabilidad de la fuente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub enum Reliability {
    /// Totalmente fiable.
    A,
    /// Normalmente fiable.
    B,
    /// Bastante fiable.
    C,
    /// No suele ser fiable.
    D,
    /// No fiable.
    E,
    /// No se puede evaluar.
    F,
}

impl Reliability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::E => "E",
            Self::F => "F",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Self::A, Self::B, Self::C, Self::D, Self::E, Self::F]
            .into_iter()
            .find(|r| r.as_str() == value)
    }

    /// Peso numérico usado en el cálculo de confianza.
    pub const fn weight(self) -> f64 {
        match self {
            Self::A => 0.95,
            Self::B => 0.85,
            Self::C => 0.65,
            Self::D => 0.45,
            Self::E => 0.2,
            Self::F => 0.5,
        }
    }
}

/// Credibilidad de una observación (1 = confirmada … 6 = no evaluable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(try_from = "u8", into = "u8")]
pub struct Credibility(u8);

impl Credibility {
    /// Confirmada por otras fuentes o por el propio protocolo.
    pub const CONFIRMED: Self = Self(1);
    /// Probablemente cierta (dato estructurado de una fuente con autoridad).
    pub const PROBABLE: Self = Self(2);
    /// Posiblemente cierta (p. ej. extraída de texto libre).
    pub const POSSIBLE: Self = Self(3);
    /// No se puede valorar (p. ej. datos de una fuente que el analista dio de alta).
    pub const CANNOT_JUDGE: Self = Self(6);

    pub const fn value(self) -> u8 {
        self.0
    }

    pub const fn weight(self) -> f64 {
        match self.0 {
            1 => 1.0,
            2 => 0.85,
            3 => 0.65,
            4 => 0.45,
            5 => 0.25,
            _ => 0.5,
        }
    }
}

impl TryFrom<u8> for Credibility {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if (1..=6).contains(&value) {
            Ok(Self(value))
        } else {
            Err(format!("credibilidad fuera de rango: {value}"))
        }
    }
}

impl From<Credibility> for u8 {
    fn from(value: Credibility) -> Self {
        value.0
    }
}

/// Confianza de una observación aislada.
pub fn observation_confidence(reliability: Reliability, credibility: Credibility) -> f64 {
    reliability.weight() * credibility.weight()
}

/// Combina confianzas de fuentes independientes (noisy-OR): `1 − Π(1 − cᵢ)`.
pub fn combine_independent(confidences: impl IntoIterator<Item = f64>) -> f64 {
    let disbelief: f64 = confidences
        .into_iter()
        .map(|c| 1.0 - c.clamp(0.0, 1.0))
        .product();
    1.0 - disbelief
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum RelationshipStatus {
    Observed,
    Corroborated,
    AnalystVerified,
    Inferred,
    Disputed,
    Refuted,
}

impl RelationshipStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Corroborated => "corroborated",
            Self::AnalystVerified => "analyst_verified",
            Self::Inferred => "inferred",
            Self::Disputed => "disputed",
            Self::Refuted => "refuted",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Observed,
            Self::Corroborated,
            Self::AnalystVerified,
            Self::Inferred,
            Self::Disputed,
            Self::Refuted,
        ]
        .into_iter()
        .find(|s| s.as_str() == value)
    }

    /// Estados que solo cambia el analista: el recálculo automático no los toca.
    pub const fn is_analyst_decision(self) -> bool {
        matches!(self, Self::AnalystVerified | Self::Disputed | Self::Refuted)
    }
}

/// Qué afirma una observación: un código (`dns.a`, `registration.registrar`…) y, si el objeto
/// es una entidad, el tipo de relación del grafo que produce.
///
/// Es un vocabulario abierto: cada módulo puede declarar sus propios predicados con
/// [`Predicate::new`] sin modificar este crate, el almacenamiento ni la interfaz. Las constantes
/// de abajo son el vocabulario común de los módulos de dominio. Fuentes distintas que afirman lo
/// mismo (NS por DNS y por RDAP) deben producir el mismo tipo de relación para converger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Predicate {
    code: &'static str,
    relationship: Option<&'static str>,
}

impl Predicate {
    /// `code`: `<familia>.<hecho>` en minúsculas. `relationship`: tipo de arista en
    /// `snake_case`, o `None` si el predicado solo admite literales.
    pub const fn new(code: &'static str, relationship: Option<&'static str>) -> Self {
        Self { code, relationship }
    }

    pub const DNS_A: Self = Self::new("dns.a", Some("resolves_to"));
    pub const DNS_AAAA: Self = Self::new("dns.aaaa", Some("resolves_to"));
    pub const DNS_CNAME: Self = Self::new("dns.cname", Some("cname_to"));
    pub const DNS_MX: Self = Self::new("dns.mx", Some("has_mx"));
    pub const DNS_NS: Self = Self::new("dns.ns", Some("has_ns"));
    pub const DNS_TXT: Self = Self::new("dns.txt", None);
    pub const REGISTRATION_REGISTRAR: Self =
        Self::new("registration.registrar", Some("registered_with"));
    pub const REGISTRATION_CREATED: Self = Self::new("registration.created", None);
    pub const REGISTRATION_EXPIRES: Self = Self::new("registration.expires", None);
    pub const REGISTRATION_UPDATED: Self = Self::new("registration.updated", None);
    pub const REGISTRATION_STATUS: Self = Self::new("registration.status", None);
    pub const REGISTRATION_NAMESERVER: Self = Self::new("registration.nameserver", Some("has_ns"));
    pub const CT_SUBDOMAIN_OF: Self = Self::new("ct.subdomain_of", Some("subdomain_of"));

    pub const fn as_str(self) -> &'static str {
        self.code
    }

    /// Tipo de relación que produce (si el objeto es una entidad).
    pub const fn relationship_kind(self) -> Option<&'static str> {
        self.relationship
    }
}

impl Serialize for Predicate {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.code)
    }
}

/// Descripción estática de una fuente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub class: SourceClass,
    pub reliability: Reliability,
    /// Fuentes del mismo grupo no son independientes entre sí (p. ej. dos buscadores de los
    /// mismos logs de Certificate Transparency) y no se corroboran mutuamente.
    pub independence_group: &'static str,
    pub url: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservationObject {
    Entity(EntityRef),
    Literal(String),
}

/// Respuesta original de una fuente, tal como se recibió.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDraft {
    pub fetched_at: String,
    /// Descripción de la petición, sin secretos.
    pub request_summary: String,
    pub media_type: String,
    pub body: Vec<u8>,
}

/// Afirmación que una fuente hace a partir de un artefacto.
#[derive(Debug, Clone, PartialEq)]
pub struct ObservationDraft {
    pub subject: EntityRef,
    pub predicate: Predicate,
    pub object: ObservationObject,
    pub observed_at: String,
    pub method: &'static str,
    pub credibility: Credibility,
    /// Pasos aplicados al dato original (p. ej. `idna-to-ascii`, `strip-wildcard`).
    pub transformations: Vec<&'static str>,
    /// Datos adicionales del hecho (p. ej. prioridad MX, TTL).
    pub qualifiers: serde_json::Value,
    /// Índice del artefacto (en el mismo `SourceOutcome`) del que procede.
    pub artifact: Option<usize>,
}

/// Resultado de consultar una fuente.
#[derive(Debug, Clone)]
pub struct SourceOutcome {
    pub source: SourceInfo,
    pub artifacts: Vec<ArtifactDraft>,
    pub observations: Vec<ObservationDraft>,
    /// Problemas que hacen el resultado incompleto (una consulta falló, se truncó…).
    pub warnings: Vec<String>,
    /// Información que no afecta a la completitud (p. ej. valores descartados por no ser
    /// del tipo esperado).
    pub notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noisy_or_grows_with_independent_sources() {
        let one = combine_independent([0.7]);
        let two = combine_independent([0.7, 0.7]);
        assert!((one - 0.7).abs() < 1e-9);
        assert!((two - 0.91).abs() < 1e-9);
        assert!(two > one && two < 1.0);
        assert!(combine_independent([]).abs() < 1e-9);
    }

    #[test]
    fn credibility_is_bounded() {
        assert!(Credibility::try_from(0).is_err());
        assert!(Credibility::try_from(7).is_err());
        assert_eq!(Credibility::try_from(2).map(Credibility::value), Ok(2));
    }

    #[test]
    fn observation_confidence_orders_sources() {
        let strong = observation_confidence(Reliability::A, Credibility::PROBABLE);
        let weak = observation_confidence(Reliability::C, Credibility::POSSIBLE);
        assert!(strong > weak);
    }

    #[test]
    fn predicates_serialize_as_their_code() {
        let json = serde_json::to_string(&Predicate::DNS_A).unwrap();
        assert_eq!(json, "\"dns.a\"");
    }

    #[test]
    fn modules_can_declare_new_predicates() {
        const ASN: Predicate = Predicate::new("ip.asn", Some("announced_by"));
        assert_eq!(ASN.as_str(), "ip.asn");
        assert_eq!(ASN.relationship_kind(), Some("announced_by"));
    }

    #[test]
    fn nameservers_from_dns_and_registry_converge() {
        assert_eq!(
            Predicate::DNS_NS.relationship_kind(),
            Predicate::REGISTRATION_NAMESERVER.relationship_kind()
        );
        assert_eq!(Predicate::DNS_TXT.relationship_kind(), None);
    }

    #[test]
    fn analyst_decisions_are_protected() {
        assert!(RelationshipStatus::Refuted.is_analyst_decision());
        assert!(!RelationshipStatus::Corroborated.is_analyst_decision());
    }
}
