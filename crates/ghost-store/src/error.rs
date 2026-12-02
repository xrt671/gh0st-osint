use std::path::PathBuf;

use ghost_core::{InvestigationId, ValidationError};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Validation(#[from] ValidationError),

    #[error("la investigación {0} no existe")]
    NotFound(InvestigationId),

    #[error("la nota {0} no existe")]
    NoteNotFound(Uuid),

    #[error("la entidad {0} no existe en esta investigación")]
    EntityNotFound(String),

    #[error("el estado de la vista no es un objeto JSON válido o es demasiado grande")]
    InvalidViewState,

    #[error("la relación {0} no existe en esta investigación")]
    RelationshipNotFound(String),

    #[error("falta el archivo de la investigación: {}", .0.display())]
    FileMissing(PathBuf),

    #[error("ya existe una investigación con el identificador {0}")]
    AlreadyExists(InvestigationId),

    #[error("el archivo no es una investigación GH0ST compatible: {0}")]
    IncompatibleFile(String),

    #[error("el archivo usa un esquema más reciente que el soportado por esta versión de GH0ST")]
    NewerSchema,

    #[error("el destino no puede ser el propio archivo de la investigación")]
    SameFile,

    #[error("datos corruptos: {0}")]
    Corrupt(String),

    #[error("base de datos: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("migración: {0}")]
    Migration(rusqlite_migration::Error),

    #[error("E/S: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite_migration::Error> for StoreError {
    fn from(error: rusqlite_migration::Error) -> Self {
        use rusqlite_migration::{Error, MigrationDefinitionError};
        match error {
            Error::MigrationDefinition(MigrationDefinitionError::DatabaseTooFarAhead) => {
                Self::NewerSchema
            }
            other => Self::Migration(other),
        }
    }
}

pub(crate) type Result<T> = std::result::Result<T, StoreError>;
