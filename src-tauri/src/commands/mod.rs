//! Comandos IPC. Un módulo por área funcional.
//!
//! Cada comando nuevo debe declararse también en `build.rs` (manifiesto de la app) y
//! concederse en `capabilities/` a las ventanas que lo necesiten.

pub mod app;
pub mod appearance;
pub mod certificate;
pub mod email;
pub mod graph;
pub mod inference;
pub mod intel;
pub mod investigations;
pub mod ip;
pub mod metadata;
pub mod organization;
pub mod report;
pub mod threat;
pub mod update;
pub mod windows;
