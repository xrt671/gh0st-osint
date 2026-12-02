//! Informes de GH0ST (ADR 0007).
//!
//! Un informe es un documento JSON `{ meta, labels, data }`:
//!
//! - `meta`: título, autor, clasificación TLP, conclusiones del analista, fecha y generador;
//! - `labels`: textos traducidos que envía la interfaz (una sola fuente de traducciones);
//! - `data`: la instantánea de la investigación (`ghost_store::report_data::ReportData`).
//!
//! Se representa en tres formatos:
//!
//! - **JSON**: `meta` + `data`, esquema versionado, para otras herramientas;
//! - **HTML**: autocontenido, minijinja con autoescape y CSP que prohíbe scripts y recursos
//!   externos;
//! - **PDF**: Typst embebido con sus fuentes. Los datos llegan a la plantilla como un archivo
//!   JSON virtual (`json("data.json")`): ningún texto de una fuente se interpreta como marcado.
//!
//! Nada de esto toca la red ni el disco.

mod html;
mod pdf;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

pub use html::render_html;
pub use pdf::render_pdf;

/// Límites de los textos que llegan de la interfaz.
pub const MAX_TITLE: usize = 200;
pub const MAX_AUTHOR: usize = 120;
pub const MAX_CONCLUSIONS: usize = 20_000;
pub const MAX_LABELS: usize = 5_000;
pub const MAX_LABEL_CHARS: usize = 2_000;

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("plantilla HTML: {0}")]
    Html(String),
    #[error("composición del PDF: {0}")]
    Pdf(String),
}

/// Protocolo de clasificación del informe (FIRST TLP 2.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tlp {
    #[serde(rename = "TLP:CLEAR")]
    Clear,
    #[serde(rename = "TLP:GREEN")]
    Green,
    #[serde(rename = "TLP:AMBER")]
    Amber,
    #[serde(rename = "TLP:AMBER+STRICT")]
    AmberStrict,
    #[serde(rename = "TLP:RED")]
    Red,
}

impl Tlp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "TLP:CLEAR",
            Self::Green => "TLP:GREEN",
            Self::Amber => "TLP:AMBER",
            Self::AmberStrict => "TLP:AMBER+STRICT",
            Self::Red => "TLP:RED",
        }
    }

    /// Color oficial del texto de la etiqueta sobre fondo negro.
    pub const fn color(self) -> &'static str {
        match self {
            Self::Clear => "#FFFFFF",
            Self::Green => "#33FF00",
            Self::Amber | Self::AmberStrict => "#FFC000",
            Self::Red => "#FF2B2B",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportMeta {
    pub title: String,
    pub author: Option<String>,
    pub classification: Tlp,
    pub classification_color: &'static str,
    pub conclusions: String,
    /// `es` o `en`.
    pub language: String,
    pub generated_at: String,
    pub generator: String,
    /// Las direcciones de correo se han ocultado parcialmente.
    pub redacted: bool,
}

/// Documento completo que reciben las plantillas.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReportDocument {
    pub meta: ReportMeta,
    pub labels: BTreeMap<String, String>,
    pub data: serde_json::Value,
}

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::unwrap_used)] // expresión fija, probada en los tests
    Regex::new(r"(?i)\b([a-z0-9._%+\-])([a-z0-9._%+\-]*)@([a-z0-9.\-]+\.[a-z]{2,})\b").unwrap()
});

fn visit_strings(value: &mut serde_json::Value, f: &mut impl FnMut(&mut String)) {
    match value {
        serde_json::Value::String(text) => f(text),
        serde_json::Value::Array(items) => items.iter_mut().for_each(|v| visit_strings(v, f)),
        serde_json::Value::Object(map) => map.values_mut().for_each(|v| visit_strings(v, f)),
        _ => {}
    }
}

/// Oculta la parte local de las direcciones de correo (`ana@example.com` → `a***@example.com`)
/// en todos los textos del documento. La parte local también se oculta donde aparece sola
/// (p. ej. el dato «parte local» de Email Intelligence), si tiene al menos 4 caracteres.
pub fn redact_emails(value: &mut serde_json::Value) {
    let mut locals = BTreeSet::new();
    visit_strings(value, &mut |text| {
        for caps in EMAIL.captures_iter(text) {
            let local = format!("{}{}", &caps[1], &caps[2]);
            if local.chars().count() >= 4 {
                locals.insert(local.to_lowercase());
            }
        }
    });
    let standalone = if locals.is_empty() {
        None
    } else {
        let alternatives: Vec<String> = locals.iter().map(|l| regex::escape(l)).collect();
        Regex::new(&format!(
            r"(?i)(^|[^a-z0-9._%+\-@])({})($|[^a-z0-9._%+\-@])",
            alternatives.join("|")
        ))
        .ok()
    };
    visit_strings(value, &mut |text| {
        if EMAIL.is_match(text) {
            *text = EMAIL.replace_all(text, "$1***@$3").into_owned();
        }
        if let Some(re) = &standalone
            && re.is_match(text)
        {
            *text = re
                .replace_all(text, |caps: &regex::Captures<'_>| {
                    let first: String = caps[2].chars().take(1).collect();
                    format!("{}{first}***{}", &caps[1], &caps[3])
                })
                .into_owned();
        }
    });
}

impl ReportDocument {
    /// Arma el documento. Recorta los textos de la interfaz a sus límites.
    pub fn new(
        mut meta: ReportMeta,
        labels: BTreeMap<String, String>,
        mut data: serde_json::Value,
    ) -> Self {
        meta.title = meta.title.trim().chars().take(MAX_TITLE).collect();
        meta.author = meta
            .author
            .map(|a| a.trim().chars().take(MAX_AUTHOR).collect::<String>())
            .filter(|a| !a.is_empty());
        meta.conclusions = meta
            .conclusions
            .trim()
            .chars()
            .take(MAX_CONCLUSIONS)
            .collect();
        meta.classification_color = meta.classification.color();
        let labels = labels
            .into_iter()
            .take(MAX_LABELS)
            .map(|(k, v)| (k, v.chars().take(MAX_LABEL_CHARS).collect()))
            .collect();
        if meta.redacted {
            redact_emails(&mut data);
            let mut title = serde_json::Value::String(meta.title.clone());
            redact_emails(&mut title);
            meta.title = title.as_str().unwrap_or_default().to_owned();
            let mut conclusions = serde_json::Value::String(meta.conclusions.clone());
            redact_emails(&mut conclusions);
            meta.conclusions = conclusions.as_str().unwrap_or_default().to_owned();
        }
        Self { meta, labels, data }
    }

    /// JSON para otras herramientas: `meta` y `data` (sin los textos de la interfaz).
    pub fn render_json(&self) -> Vec<u8> {
        let value = serde_json::json!({ "meta": self.meta, "data": self.data });
        serde_json::to_vec_pretty(&value).unwrap_or_default()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn document(data: serde_json::Value) -> ReportDocument {
        let labels = BTreeMap::from([
            (
                "report.section.summary".to_owned(),
                "Resumen ejecutivo".to_owned(),
            ),
            ("kind.domain".to_owned(), "Dominio".to_owned()),
        ]);
        ReportDocument::new(
            ReportMeta {
                title: "  Informe <script>alert(1)</script>  ".into(),
                author: Some("   ".into()),
                classification: Tlp::Amber,
                classification_color: "",
                conclusions: "Contacto: ana.garcia@example.com".into(),
                language: "es".into(),
                generated_at: "2026-12-01T10:00:00.000Z".into(),
                generator: "GH0ST 0.1.0".into(),
                redacted: true,
            },
            labels,
            data,
        )
    }

    pub(crate) fn sample_data() -> serde_json::Value {
        serde_json::json!({
            "schema": "gh0st-report",
            "schemaVersion": 1,
            "investigation": {
                "id": "x", "name": "ACME", "objective": "Mapear #infra *pública*",
                "description": "", "opsecProfile": "standard",
                "createdAt": "2026-12-01T10:00:00.000Z", "updatedAt": "2026-12-01T10:00:00.000Z"
            },
            "options": { "minConfidence": 0.0, "includeRefuted": false, "includeInferred": true,
                         "includeNotes": true, "includeEvidence": true, "includeBreaches": false },
            "stats": { "entities": 2, "entitiesByKind": [{"key": "domain", "count": 1}],
                       "relationships": 1, "relationshipsByStatus": [{"key": "observed", "count": 1}],
                       "observations": 3, "artifacts": 1 },
            "runs": [{ "module": "domain", "input": "example.com", "inputKind": "domain",
                       "startedAt": "2026-12-01T10:00:00.000Z", "finishedAt": null,
                       "status": "ok", "opsecProfile": "standard" }],
            "sources": [{ "name": "DNS", "class": "target_indirect", "reliability": "B",
                          "url": null, "observations": 3 }],
            "targets": [{ "kind": "domain", "value": "example.com",
                          "firstSeen": "2026-12-01T10:00:00.000Z", "lastSeen": "2026-12-01T10:00:00.000Z",
                          "facts": [{ "predicate": "dns.txt", "value": "#set page(width: 1pt) <b>x</b> $x$ admin@example.com",
                                      "sources": ["DNS"], "firstSeen": "2026-12-01T10:00:00.000Z",
                                      "lastSeen": "2026-12-01T10:00:00.000Z", "current": true }],
                          "factsTruncated": false }],
            "relationships": [{ "from": "example.com", "fromKind": "domain", "kind": "resolves_to",
                                "to": "192.0.2.1", "toKind": "ip", "status": "observed",
                                "confidence": 0.72, "sources": ["DNS"], "ruleId": null,
                                "firstSeen": "2026-12-01T10:00:00.000Z", "lastSeen": "2026-12-01T10:00:00.000Z" }],
            "threats": [{ "indicator": "192.0.2.1", "kind": "ip",
                          "verdicts": [{ "source": "OTX", "verdict": "low", "reason": "2 pulsos",
                                         "seen": "2026-12-01T10:00:00.000Z" }] }],
            "decisions": [{ "ts": "2026-12-01T10:00:00.000Z", "subject": "example.com",
                            "kind": "controlled_by", "object": "ACME", "fromStatus": "inferred",
                            "toStatus": "analyst_verified", "reason": "Confirmado" }],
            "notes": [{ "createdAt": "2026-12-01T10:00:00.000Z", "target": null, "body": "Nota\nsegunda línea" }],
            "evidence": [{ "source": "DNS", "fetchedAt": "2026-12-01T10:00:00.000Z",
                           "request": "A example.com", "mediaType": "application/dns-message",
                           "sha256": "ab".repeat(32) }],
            "integrity": { "status": "valid", "entries": 5, "lastHash": "cd".repeat(32) },
            "truncated": { "relationships": false, "evidence": false }
        })
    }

    #[test]
    fn emails_are_redacted_everywhere() {
        let doc = document(sample_data());
        assert_eq!(doc.meta.conclusions, "Contacto: a***@example.com");
        let fact = &doc.data["targets"][0]["facts"][0]["value"];
        assert!(fact.as_str().unwrap().contains("a***@example.com"));
        let mut loose = serde_json::json!({
            "a": "ana.garcia@example.com",
            "b": "ana.garcia",
            "c": "Usuario: ana.garcia, otro: ana.garciaz",
            "d": "bob@example.com y bob",
        });
        redact_emails(&mut loose);
        assert_eq!(loose["b"], "a***");
        assert_eq!(loose["c"], "Usuario: a***, otro: ana.garciaz");
        // Partes locales cortas: no se buscan sueltas (demasiados falsos positivos).
        assert_eq!(loose["d"], "b***@example.com y bob");
        assert!(!doc.render_json().windows(5).any(|w| w == b"admin"));
    }

    #[test]
    fn ui_texts_are_trimmed_and_bounded() {
        let doc = document(sample_data());
        assert_eq!(doc.meta.title, "Informe <script>alert(1)</script>");
        assert_eq!(doc.meta.author, None);
        assert_eq!(doc.meta.classification_color, "#FFC000");
        let json: serde_json::Value = serde_json::from_slice(&doc.render_json()).unwrap();
        assert_eq!(json["meta"]["classification"], "TLP:AMBER");
        assert!(json.get("labels").is_none());
    }
}
