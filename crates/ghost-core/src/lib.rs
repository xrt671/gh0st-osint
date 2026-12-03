//! Tipos de dominio de GH0ST.
//!
//! Este crate no hace E/S: define los tipos que comparten el almacenamiento, el motor y la capa
//! IPC, y las reglas de validación que se aplican en la frontera.

pub mod activity;
pub mod custom_source;
pub mod entity;
pub mod investigation;
pub mod ip;
pub mod lang;
pub mod opsec;
pub mod provenance;
pub mod settings;
pub mod validation;

pub use activity::ActivityAction;
pub use entity::{EntityKind, EntityRef};
pub use investigation::{InvestigationId, InvestigationPatch, NewInvestigation};
pub use opsec::{OpsecProfile, SourceClass};
pub use validation::ValidationError;
