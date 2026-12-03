//! Idioma de los textos que el motor muestra al usuario: avisos y notas de cada paso, fallos de
//! las fuentes y motivos de los veredictos.
//!
//! La interfaz traduce lo suyo; el motor escribe sus mensajes en el idioma que la interfaz le
//! indica (`set`). Es un valor de proceso: todas las ventanas comparten idioma. Los registros
//! (`tracing`) siguen en español: no los lee el usuario final.
//!
//! Cada mensaje se escribe en los dos idiomas en el mismo sitio con [`tr!`](crate::tr), para que
//! no pueda faltar una traducción.

use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Es,
    En,
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// Fija el idioma de los mensajes que se generen a partir de ahora.
pub fn set(lang: Lang) {
    CURRENT.store(lang as u8, Ordering::Relaxed);
}

/// Idioma actual (español hasta que la interfaz indique otro).
pub fn current() -> Lang {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Lang::En,
        _ => Lang::Es,
    }
}

/// Texto en el idioma actual. Mismos argumentos que `format!`, primero el español:
/// `tr!("{n} certificados", "{n} certificates")`.
#[macro_export]
macro_rules! tr {
    ($es:literal, $en:literal $(, $($arg:tt)*)?) => {
        match $crate::lang::current() {
            $crate::lang::Lang::Es => format!($es $(, $($arg)*)?),
            $crate::lang::Lang::En => format!($en $(, $($arg)*)?),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_in_the_current_language() {
        let n = 3;
        assert_eq!(current(), Lang::Es);
        assert_eq!(
            tr!("{n} certificados", "{n} certificates"),
            "3 certificados"
        );
        set(Lang::En);
        assert_eq!(
            tr!("{n} certificados", "{n} certificates"),
            "3 certificates"
        );
        assert_eq!(tr!("de {}", "of {}", n + 1), "of 4");
        set(Lang::Es);
    }
}
