//! Informe HTML autocontenido: minijinja con autoescape y CSP sin scripts.

use std::collections::BTreeMap;
use std::sync::Arc;

use minijinja::Environment;
use minijinja::value::{Serde, Value};

use crate::{ReportDocument, ReportError};

const TEMPLATE: &str = include_str!("../templates/report.html");

/// Fecha ISO 8601 → `2026-12-01 10:00 UTC`.
pub(crate) fn short_date(iso: &str) -> String {
    match (iso.get(..10), iso.get(11..16)) {
        (Some(date), Some(time)) => format!("{date} {time} UTC"),
        _ => iso.to_owned(),
    }
}

pub(crate) fn percent(value: f64) -> String {
    format!("{:.0} %", (value * 100.0).clamp(0.0, 100.0))
}

pub fn render_html(doc: &ReportDocument) -> Result<Vec<u8>, ReportError> {
    let mut env = Environment::new();
    // Autoescape HTML siempre, sea cual sea el nombre de la plantilla.
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    let labels: Arc<BTreeMap<String, String>> = Arc::new(doc.labels.clone());
    env.add_function(
        "l",
        move |key: String, fallback: Option<String>| -> String {
            labels.get(&key).cloned().or(fallback).unwrap_or(key)
        },
    );
    env.add_filter("date", |iso: String| short_date(&iso));
    env.add_filter("pct", |value: f64| percent(value));
    env.add_template("report.html", TEMPLATE)
        .map_err(|e| ReportError::Html(e.to_string()))?;
    let template = env
        .get_template("report.html")
        .map_err(|e| ReportError::Html(e.to_string()))?;
    let html = template
        .render(Value::from(Serde(doc)))
        .map_err(|e| ReportError::Html(e.to_string()))?;
    Ok(html.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{document, sample_data};

    #[test]
    fn html_escapes_everything_and_forbids_scripts() {
        let html = String::from_utf8(render_html(&document(sample_data())).unwrap()).unwrap();
        assert!(html.contains("Content-Security-Policy"));
        assert!(
            html.contains("default-src &#x27;none&#x27;") || html.contains("default-src 'none'")
        );
        // El título del analista y los datos de las fuentes salen escapados.
        assert!(html.contains("Informe &lt;script&gt;alert(1)&lt;&#x2f;script&gt;"));
        assert!(html.contains("&lt;b&gt;x&lt;&#x2f;b&gt;"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("<b>x"));
        // Textos de la interfaz y valores por defecto.
        assert!(html.contains("Resumen ejecutivo"));
        assert!(html.contains("TLP:AMBER"));
        assert!(html.contains("72 %"));
        assert!(html.contains("2026-12-01 10:00 UTC"));
        assert!(html.contains("a***@example.com"));
    }

    #[test]
    fn dates_and_percentages_are_formatted() {
        assert_eq!(
            short_date("2026-12-01T10:00:00.000Z"),
            "2026-12-01 10:00 UTC"
        );
        assert_eq!(short_date("raro"), "raro");
        assert_eq!(percent(0.715), "72 %");
        assert_eq!(percent(7.0), "100 %");
    }
}
