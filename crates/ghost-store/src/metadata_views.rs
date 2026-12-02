//! Vistas de lectura del módulo Metadata Intelligence.

use serde::Serialize;

use crate::error::Result;
use crate::file::InvestigationFile;
use crate::views::{EntitySummary, FactView, RunView};

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct MetadataView {
    /// El documento (entidad `document`, clave SHA-256).
    pub document: Option<EntitySummary>,
    /// Nombre(s), tamaño, tipo, hashes y propiedades del formato (`file.*`).
    pub file: Vec<FactView>,
    /// Metadatos, hallazgos y entidades mencionadas (`metadata.*`).
    pub metadata: Vec<FactView>,
    pub runs: Vec<RunView>,
}

impl InvestigationFile {
    /// `sha256`: hash del archivo en minúsculas.
    pub(crate) fn metadata_view(&self, sha256: &str) -> Result<MetadataView> {
        let document = self.entity_by_value("document", sha256)?;
        let Some(doc) = &document else {
            return Ok(MetadataView {
                document,
                file: Vec::new(),
                metadata: Vec::new(),
                runs: Vec::new(),
            });
        };
        Ok(MetadataView {
            file: self.facts(&doc.id, "file.")?,
            metadata: self.facts(&doc.id, "metadata.")?,
            runs: self
                .runs_for(&doc.id)?
                .into_iter()
                .filter(|r| r.module == "metadata")
                .collect(),
            document,
        })
    }
}
