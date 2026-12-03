//! Aspecto nativo de las ventanas: tema de la barra de título y color de fondo.
//!
//! La interfaz guarda el tema en `localStorage`, que Rust no puede leer al arrancar. Por eso la
//! preferencia se copia también a `<config>/appearance`: la ventana principal se crea oculta
//! (`tauri.conf.json`), recibe aquí el fondo de su tema y solo entonces se muestra. Así no se ve
//! un fondo oscuro antes de una interfaz clara, ni al revés.

use std::path::PathBuf;
use std::sync::Mutex;

use serde::Deserialize;
use tauri::window::Color;
use tauri::{AppHandle, Manager, Runtime, State, Theme, WebviewWindow};

use crate::error::AppError;

/// Fondo de cada tema: el mismo que `--color-bg` en `ui/styles/index.css`.
const DARK_BACKGROUND: Color = Color(0x0B, 0x0D, 0x10, 0xFF);
const LIGHT_BACKGROUND: Color = Color(0xF4, 0xF5, 0xF7, 0xFF);

const FILE_NAME: &str = "appearance";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    Light,
    /// El aspecto de siempre: también sin preferencia guardada.
    #[default]
    Dark,
    System,
}

impl ThemePreference {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::System => "system",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            "system" => Some(Self::System),
            _ => None,
        }
    }

    /// Tema que se fuerza en la ventana; `None` sigue al sistema.
    const fn native(self) -> Option<Theme> {
        match self {
            Self::Light => Some(Theme::Light),
            Self::Dark => Some(Theme::Dark),
            Self::System => None,
        }
    }
}

/// Preferencia en uso, para las ventanas que se abran después.
#[derive(Default)]
pub struct Appearance(Mutex<ThemePreference>);

impl Appearance {
    pub fn get(&self) -> ThemePreference {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set(&self, preference: ThemePreference) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = preference;
    }
}

fn file_path<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|dir| dir.join(FILE_NAME))
}

/// Preferencia guardada (o la de por defecto si no hay ninguna o no se puede leer).
pub fn load<R: Runtime>(app: &AppHandle<R>) -> ThemePreference {
    file_path(app)
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| ThemePreference::parse(&text))
        .unwrap_or_default()
}

/// Fondo del tema que se verá: con `System`, el que tenga la ventana.
fn background<R: Runtime>(window: &WebviewWindow<R>, preference: ThemePreference) -> Color {
    let theme = preference
        .native()
        .or_else(|| window.theme().ok())
        .unwrap_or(Theme::Dark);
    match theme {
        Theme::Light => LIGHT_BACKGROUND,
        _ => DARK_BACKGROUND,
    }
}

/// Aplica el tema a una ventana. Un fallo solo afecta al aspecto: se registra y se sigue.
pub fn apply<R: Runtime>(window: &WebviewWindow<R>, preference: ThemePreference) {
    if let Err(error) = window.set_theme(preference.native()) {
        tracing::debug!(%error, window = window.label(), "no se pudo fijar el tema nativo");
    }
    if let Err(error) = window.set_background_color(Some(background(window, preference))) {
        tracing::debug!(%error, window = window.label(), "no se pudo fijar el fondo");
    }
}

/// Fondo con el que crear una ventana nueva.
pub fn initial_background(preference: ThemePreference) -> Color {
    match preference {
        ThemePreference::Light => LIGHT_BACKGROUND,
        _ => DARK_BACKGROUND,
    }
}

/// Guarda la preferencia de tema y la aplica a todas las ventanas abiertas.
#[tauri::command]
#[specta::specta]
pub fn set_appearance(
    app: AppHandle,
    appearance: State<'_, Appearance>,
    theme: ThemePreference,
) -> Result<(), AppError> {
    appearance.set(theme);
    for window in app.webview_windows().values() {
        apply(window, theme);
    }
    // Solo se escribe si cambia: la interfaz lo envía en cada arranque.
    if let Some(path) = file_path(&app)
        && std::fs::read_to_string(&path).ok().as_deref() != Some(theme.as_str())
    {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| AppError::internal("No se pudo guardar el tema", &e))?;
        }
        std::fs::write(&path, theme.as_str())
            .map_err(|e| AppError::internal("No se pudo guardar el tema", &e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_round_trips_through_the_file_format() {
        for preference in [
            ThemePreference::Light,
            ThemePreference::Dark,
            ThemePreference::System,
        ] {
            assert_eq!(
                ThemePreference::parse(preference.as_str()),
                Some(preference)
            );
        }
    }

    #[test]
    fn unknown_or_empty_file_falls_back_to_dark() {
        assert_eq!(ThemePreference::parse("sepia"), None);
        assert_eq!(ThemePreference::parse(""), None);
        assert_eq!(ThemePreference::default(), ThemePreference::Dark);
    }

    #[test]
    fn preference_is_parsed_from_snake_case() {
        let theme: Result<ThemePreference, _> = serde_json::from_str(r#""system""#);
        assert_eq!(theme.ok(), Some(ThemePreference::System));
    }
}
