//! Informes: reúne la instantánea de la investigación y la representa en el formato
//! pedido. No toca la red. Escribir el archivo es cosa del llamador (diálogo del sistema).

use std::collections::BTreeMap;

use ghost_core::InvestigationId;
use ghost_report::{ReportDocument, ReportMeta, Tlp};
use ghost_store::report_data::{ReportOptions, ReportSummary};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{Engine, EngineError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    Pdf,
    Html,
    Json,
}

impl ReportFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Html => "html",
            Self::Json => "json",
        }
    }
}

/// Clasificación TLP 2.0 del informe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Clear,
    Green,
    Amber,
    AmberStrict,
    Red,
}

impl From<Classification> for Tlp {
    fn from(value: Classification) -> Self {
        match value {
            Classification::Clear => Self::Clear,
            Classification::Green => Self::Green,
            Classification::Amber => Self::Amber,
            Classification::AmberStrict => Self::AmberStrict,
            Classification::Red => Self::Red,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ReportRequest {
    pub format: ReportFormat,
    pub title: String,
    pub author: Option<String>,
    pub classification: Classification,
    /// Conclusiones del analista (texto libre).
    pub conclusions: String,
    /// `es` o `en`.
    pub language: String,
    /// Ocultar parcialmente las direcciones de correo.
    pub redact_emails: bool,
    pub options: ReportOptions,
    /// Textos traducidos de la interfaz que usan las plantillas.
    pub labels: BTreeMap<String, String>,
}

/// Informe generado, listo para escribir.
#[derive(Debug, Clone)]
pub struct GeneratedReport {
    pub bytes: Vec<u8>,
    pub extension: &'static str,
    /// SHA-256 del archivo, para el historial.
    pub sha256: String,
    pub title: String,
}

fn sanitize_options(mut options: ReportOptions) -> ReportOptions {
    options.min_confidence = if options.min_confidence.is_finite() {
        options.min_confidence.clamp(0.0, 1.0)
    } else {
        0.0
    };
    options
}

impl Engine {
    /// Qué incluirá un informe con estas opciones.
    pub fn report_summary(
        &self,
        investigation: InvestigationId,
        options: ReportOptions,
    ) -> Result<ReportSummary, EngineError> {
        Ok(self
            .workspace
            .report_data(investigation, &sanitize_options(options))?
            .summary())
    }

    /// Genera el informe. Operación bloqueante (el PDF se compone en este hilo).
    pub fn generate_report(
        &self,
        investigation: InvestigationId,
        request: ReportRequest,
    ) -> Result<GeneratedReport, EngineError> {
        let options = sanitize_options(request.options);
        let data = self.workspace.report_data(investigation, &options)?;
        let data = serde_json::to_value(&data).map_err(|e| EngineError::Internal(e.to_string()))?;
        let title = if request.title.trim().is_empty() {
            data["investigation"]["name"]
                .as_str()
                .unwrap_or("GH0ST")
                .to_owned()
        } else {
            request.title
        };
        let language = if request.language == "en" { "en" } else { "es" };
        let document = ReportDocument::new(
            ReportMeta {
                title,
                author: request.author,
                classification: request.classification.into(),
                classification_color: "",
                conclusions: request.conclusions,
                language: language.to_owned(),
                generated_at: ghost_net::now(),
                generator: format!("GH0ST {}", env!("CARGO_PKG_VERSION")),
                redacted: request.redact_emails,
            },
            request.labels,
            data,
        );
        let bytes = match request.format {
            ReportFormat::Json => document.render_json(),
            ReportFormat::Html => ghost_report::render_html(&document)
                .map_err(|e| EngineError::Report(e.to_string()))?,
            ReportFormat::Pdf => ghost_report::render_pdf(&document)
                .map_err(|e| EngineError::Report(e.to_string()))?,
        };
        Ok(GeneratedReport {
            sha256: hex::encode(Sha256::digest(&bytes)),
            extension: request.format.extension(),
            title: document.meta.title,
            bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_sanitized() {
        let options = ReportOptions {
            min_confidence: f64::NAN,
            ..ReportOptions::default()
        };
        assert_eq!(sanitize_options(options).min_confidence, 0.0);
        let options = ReportOptions {
            min_confidence: 3.0,
            ..ReportOptions::default()
        };
        assert_eq!(sanitize_options(options).min_confidence, 1.0);
    }

    #[test]
    fn classification_maps_to_tlp() {
        assert_eq!(
            Tlp::from(Classification::AmberStrict).as_str(),
            "TLP:AMBER+STRICT"
        );
        let parsed: Classification = serde_json::from_str("\"amber_strict\"").unwrap();
        assert_eq!(parsed, Classification::AmberStrict);
    }
}
