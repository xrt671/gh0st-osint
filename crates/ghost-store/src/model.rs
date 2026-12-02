//! Estructuras que el almacenamiento devuelve a sus llamadores (y, vía IPC, a la interfaz).
//!
//! Las marcas de tiempo son strings RFC 3339 en UTC. Los contadores usan `u32` para que se
//! representen como `number` en TypeScript sin pérdida.

use ghost_core::{InvestigationId, OpsecProfile};
use serde::Serialize;
use uuid::Uuid;

/// Entrada del listado de investigaciones (procede del catálogo).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InvestigationSummary {
    pub id: InvestigationId,
    pub name: String,
    pub objective: String,
    pub opsec_profile: OpsecProfile,
    pub created_at: String,
    pub updated_at: String,
    pub last_opened_at: Option<String>,
    /// El catálogo la conoce pero su archivo `.gh0st` ya no está en disco.
    pub file_missing: bool,
}

/// Metadatos guardados dentro del archivo `.gh0st` (fuente de verdad).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InvestigationMeta {
    pub id: InvestigationId,
    pub name: String,
    pub objective: String,
    pub description: String,
    pub opsec_profile: OpsecProfile,
    pub created_at: String,
    pub updated_at: String,
    /// Versión de GH0ST que creó el archivo.
    pub created_with: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InvestigationStats {
    pub entities: u32,
    pub relationships: u32,
    pub observations: u32,
    pub sources: u32,
    pub notes: u32,
    pub activity_entries: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InvestigationDetail {
    pub meta: InvestigationMeta,
    pub stats: InvestigationStats,
    pub file_path: String,
    /// Tamaño del archivo principal (sin WAL). `f64` es exacto hasta 2^53 bytes.
    pub file_size_bytes: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Note {
    pub id: Uuid,
    pub body: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ActivityEntry {
    pub seq: u32,
    pub ts: String,
    pub actor: String,
    /// Código estable (`investigation.created`, `note.added`…); la UI lo traduce.
    pub action: String,
    pub target_kind: Option<String>,
    pub target_id: Option<String>,
    /// Objeto JSON con el detalle de la acción.
    pub details: String,
    pub hash: String,
}

/// Resultado de verificar la cadena de hashes del historial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ChainStatus {
    Valid { entries: u32 },
    Broken { seq: u32, reason: ChainBreak },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum ChainBreak {
    /// `prev_hash` no coincide con el hash de la entrada anterior.
    BrokenLink,
    /// El hash guardado no coincide con el contenido de la entrada.
    HashMismatch,
    /// Falta una entrada (salto en la secuencia).
    MissingEntry,
}
