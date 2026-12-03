//! Vistas que pueden abrirse en una ventana independiente.
//!
//! Cada vista tiene una etiqueta de ventana fija. La UI decide qué renderizar a partir de esa
//! etiqueta, y `capabilities/` concede permisos por etiqueta: una ventana separada solo recibe
//! los comandos que su vista necesita.

use serde::Deserialize;
use tauri::{AppHandle, Manager, State, WebviewUrl, WebviewWindowBuilder};

use crate::commands::appearance::{self, Appearance};
use crate::error::AppError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum DetachableView {
    Graph,
}

impl DetachableView {
    /// Etiqueta de la ventana. Debe coincidir con `capabilities/` y con `ui/main.tsx`.
    pub const fn window_label(self) -> &'static str {
        match self {
            Self::Graph => "graph",
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Graph => "GH0ST — Relationship Graph",
        }
    }
}

/// Abre la vista en su propia ventana, o enfoca la existente.
///
/// Es `async` a propósito: crear ventanas desde un comando síncrono puede bloquear el hilo
/// principal en Windows.
#[tauri::command]
#[specta::specta]
pub async fn open_view_window(
    app: AppHandle,
    appearance: State<'_, Appearance>,
    view: DetachableView,
) -> Result<(), AppError> {
    let label = view.window_label();

    if let Some(window) = app.get_webview_window(label) {
        let focus = window.unminimize().and_then(|()| window.set_focus());
        return focus.map_err(|e| AppError::internal("No se pudo enfocar la ventana", &e));
    }

    let theme = appearance.get();
    let window = WebviewWindowBuilder::new(&app, label, WebviewUrl::App("index.html".into()))
        .title(view.title())
        .inner_size(1280.0, 820.0)
        .min_inner_size(800.0, 600.0)
        .background_color(appearance::initial_background(theme))
        .build()
        .map_err(|e| AppError::internal("No se pudo abrir la ventana", &e))?;
    appearance::apply(&window, theme);

    tracing::info!(window = label, "ventana independiente abierta");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_is_parsed_from_snake_case() {
        let view: Result<DetachableView, _> = serde_json::from_str(r#""graph""#);
        assert_eq!(view.ok(), Some(DetachableView::Graph));
    }

    #[test]
    fn unknown_view_is_rejected() {
        let view: Result<DetachableView, _> = serde_json::from_str(r#""settings""#);
        assert!(view.is_err());
    }
}
