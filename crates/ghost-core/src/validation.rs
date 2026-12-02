//! Validación de texto introducido por el usuario.

use serde::Serialize;

/// Motivo estable de un fallo de validación. La UI lo traduce; el motor no muestra texto libre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum ValidationReason {
    Empty,
    TooLong,
    ControlCharacters,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("campo `{field}` no válido: {reason:?} (máximo {max_chars} caracteres)")]
pub struct ValidationError {
    pub field: &'static str,
    pub reason: ValidationReason,
    pub max_chars: usize,
}

/// Reglas para un campo de texto.
#[derive(Debug, Clone, Copy)]
pub struct TextRule {
    pub field: &'static str,
    pub max_chars: usize,
    pub required: bool,
    pub multiline: bool,
}

impl TextRule {
    /// Recorta espacios en los extremos y valida. Devuelve el valor normalizado.
    pub fn apply(&self, value: &str) -> Result<String, ValidationError> {
        let value = value.trim();
        let fail = |reason| ValidationError {
            field: self.field,
            reason,
            max_chars: self.max_chars,
        };

        if self.required && value.is_empty() {
            return Err(fail(ValidationReason::Empty));
        }
        if value.chars().count() > self.max_chars {
            return Err(fail(ValidationReason::TooLong));
        }
        let allowed = |c: char| !c.is_control() || (self.multiline && matches!(c, '\n' | '\t'));
        if !value.chars().all(allowed) {
            return Err(fail(ValidationReason::ControlCharacters));
        }
        Ok(value.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: TextRule = TextRule {
        field: "name",
        max_chars: 5,
        required: true,
        multiline: false,
    };
    const BODY: TextRule = TextRule {
        field: "body",
        max_chars: 50,
        required: false,
        multiline: true,
    };

    #[test]
    fn trims_and_accepts_valid_text() {
        assert_eq!(NAME.apply("  caso ").as_deref(), Ok("caso"));
    }

    #[test]
    fn rejects_empty_required_text() {
        assert_eq!(
            NAME.apply("   ").map_err(|e| e.reason),
            Err(ValidationReason::Empty)
        );
    }

    #[test]
    fn counts_characters_not_bytes() {
        assert!(NAME.apply("ñññññ").is_ok());
        assert_eq!(
            NAME.apply("ññññññ").map_err(|e| e.reason),
            Err(ValidationReason::TooLong)
        );
    }

    #[test]
    fn control_characters_only_allowed_as_line_breaks_in_multiline() {
        assert!(BODY.apply("a\nb\tc").is_ok());
        assert!(NAME.apply("a\nb").is_err());
        assert_eq!(
            BODY.apply("a\u{0}b").map_err(|e| e.reason),
            Err(ValidationReason::ControlCharacters)
        );
    }
}
