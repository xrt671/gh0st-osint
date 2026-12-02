//! Persistencia de GH0ST (ADR 0003).
//!
//! - Cada investigación es un archivo SQLite autocontenido (`<id>.gh0st`).
//! - `catalog.db` indexa las investigaciones y registra las operaciones de la aplicación que no
//!   pueden guardarse dentro de la propia investigación (p. ej. su borrado).
//!
//! La API pública es [`Workspace`]. Todas sus operaciones son bloqueantes: el llamador debe
//! ejecutarlas fuera del hilo de la interfaz.

mod activity;
mod catalog;
pub mod cert_views;
mod db;
pub mod email_views;
mod error;
mod file;
pub mod graph_views;
mod inference;
mod ingest;
pub mod ip_views;
pub mod metadata_views;
pub mod model;
pub mod organization_views;
pub mod report_data;
pub mod threat_views;
mod time_fmt;
pub mod views;
mod workspace;

pub use error::StoreError;
pub use inference::{
    AnalystDecision, DerivationView, InferenceItem, InferenceOverview, InferenceStats, PremiseView,
    RULES, RelationshipExplanation, Rule, RuleSummary, SupportView,
};
pub use ingest::{IngestStats, RunStatus};
pub use workspace::Workspace;
