//! Investigaciones: identificador, creación y edición.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::opsec::OpsecProfile;
use crate::validation::{TextRule, ValidationError};

pub const NAME_RULE: TextRule = TextRule {
    field: "name",
    max_chars: 120,
    required: true,
    multiline: false,
};
pub const OBJECTIVE_RULE: TextRule = TextRule {
    field: "objective",
    max_chars: 500,
    required: true,
    multiline: true,
};
pub const DESCRIPTION_RULE: TextRule = TextRule {
    field: "description",
    max_chars: 5_000,
    required: false,
    multiline: true,
};
pub const NOTE_RULE: TextRule = TextRule {
    field: "body",
    max_chars: 20_000,
    required: true,
    multiline: true,
};

/// Identificador único de una investigación (UUIDv7: ordenable por fecha de creación).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(transparent)]
pub struct InvestigationId(Uuid);

impl InvestigationId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    pub const fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

impl Default for InvestigationId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for InvestigationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

impl FromStr for InvestigationId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s).map(Self)
    }
}

/// Datos para crear una investigación, tal como llegan de la UI.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct NewInvestigation {
    pub name: String,
    pub objective: String,
    pub description: String,
    pub opsec_profile: OpsecProfile,
}

impl NewInvestigation {
    /// Devuelve una copia con los campos normalizados, o el primer error de validación.
    pub fn validated(&self) -> Result<Self, ValidationError> {
        Ok(Self {
            name: NAME_RULE.apply(&self.name)?,
            objective: OBJECTIVE_RULE.apply(&self.objective)?,
            description: DESCRIPTION_RULE.apply(&self.description)?,
            opsec_profile: self.opsec_profile,
        })
    }
}

/// Cambios parciales sobre una investigación. `None` = no cambiar.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InvestigationPatch {
    pub name: Option<String>,
    pub objective: Option<String>,
    pub description: Option<String>,
    pub opsec_profile: Option<OpsecProfile>,
}

impl InvestigationPatch {
    pub fn validated(&self) -> Result<Self, ValidationError> {
        Ok(Self {
            name: self
                .name
                .as_deref()
                .map(|v| NAME_RULE.apply(v))
                .transpose()?,
            objective: self
                .objective
                .as_deref()
                .map(|v| OBJECTIVE_RULE.apply(v))
                .transpose()?,
            description: self
                .description
                .as_deref()
                .map(|v| DESCRIPTION_RULE.apply(v))
                .transpose()?,
            opsec_profile: self.opsec_profile,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.objective.is_none()
            && self.description.is_none()
            && self.opsec_profile.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_time_ordered_and_parseable() {
        let a = InvestigationId::new();
        let b = InvestigationId::new();
        assert!(a < b);
        assert_eq!(a.to_string().parse::<InvestigationId>().ok(), Some(a));
    }

    #[test]
    fn new_investigation_is_normalized() {
        let input = NewInvestigation {
            name: "  ACME  ".into(),
            objective: " Mapear infraestructura ".into(),
            description: String::new(),
            opsec_profile: OpsecProfile::Standard,
        };
        let valid = input.validated().ok();
        assert_eq!(valid.as_ref().map(|v| v.name.as_str()), Some("ACME"));
        assert_eq!(
            valid.map(|v| v.objective),
            Some("Mapear infraestructura".into())
        );
    }

    #[test]
    fn objective_is_required() {
        let input = NewInvestigation {
            name: "ACME".into(),
            objective: " ".into(),
            description: String::new(),
            opsec_profile: OpsecProfile::Standard,
        };
        assert_eq!(input.validated().err().map(|e| e.field), Some("objective"));
    }

    #[test]
    fn patch_validates_only_present_fields() {
        let patch = InvestigationPatch {
            name: Some(" Nuevo ".into()),
            ..Default::default()
        };
        assert_eq!(
            patch.validated().ok().and_then(|p| p.name),
            Some("Nuevo".into())
        );
        assert!(InvestigationPatch::default().is_empty());
    }
}
