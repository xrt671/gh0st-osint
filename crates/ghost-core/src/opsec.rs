//! Política OPSEC (ADR 0008).

use serde::{Deserialize, Serialize};

/// Qué tipo de contacto implica consultar una fuente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum SourceClass {
    /// Sin red: análisis de archivos locales, hashes.
    Local,
    /// Consulta a un tercero; el objetivo no la ve (CT, RDAP, threat intel).
    ThirdPartyPassive,
    /// El objetivo puede observarla indirectamente (DNS vía resolver).
    TargetIndirect,
    /// Contacto directo con la infraestructura del objetivo.
    TargetDirect,
}

/// Perfil OPSEC de una investigación: qué clases de fuente permite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum OpsecProfile {
    /// Solo fuentes locales y terceros pasivos. Ninguna consulta DNS sobre nombres o direcciones
    /// del objetivo (las consultas a servicios de terceros por DNS, como Team Cymru, sí).
    Strict,
    /// Además DNS. Bloquea el contacto directo con el objetivo. Valor por defecto.
    #[default]
    Standard,
    /// Permite todas las clases, incluido el contacto directo.
    Active,
}

impl OpsecProfile {
    pub const fn allows(self, class: SourceClass) -> bool {
        match (self, class) {
            (_, SourceClass::Local | SourceClass::ThirdPartyPassive) => true,
            (Self::Strict, _) => false,
            (Self::Standard, SourceClass::TargetIndirect) => true,
            (Self::Standard, SourceClass::TargetDirect) => false,
            (Self::Active, _) => true,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Standard => "standard",
            Self::Active => "active",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "strict" => Some(Self::Strict),
            "standard" => Some(Self::Standard),
            "active" => Some(Self::Active),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SourceClass::*;

    #[test]
    fn standard_profile_blocks_direct_contact_only() {
        let p = OpsecProfile::Standard;
        assert!(p.allows(Local) && p.allows(ThirdPartyPassive) && p.allows(TargetIndirect));
        assert!(!p.allows(TargetDirect));
    }

    #[test]
    fn strict_profile_blocks_any_target_visibility() {
        let p = OpsecProfile::Strict;
        assert!(p.allows(Local) && p.allows(ThirdPartyPassive));
        assert!(!p.allows(TargetIndirect) && !p.allows(TargetDirect));
    }

    #[test]
    fn active_profile_allows_everything() {
        let all = [Local, ThirdPartyPassive, TargetIndirect, TargetDirect];
        assert!(all.into_iter().all(|c| OpsecProfile::Active.allows(c)));
    }

    #[test]
    fn string_round_trip() {
        for p in [
            OpsecProfile::Strict,
            OpsecProfile::Standard,
            OpsecProfile::Active,
        ] {
            assert_eq!(OpsecProfile::parse(p.as_str()), Some(p));
        }
        assert_eq!(OpsecProfile::parse("loose"), None);
    }
}
