//! Acciones registradas en el historial de actividad de una investigación.

/// Acción auditada. El código (`as_str`) se guarda en la base de datos y es estable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityAction {
    InvestigationCreated,
    InvestigationUpdated,
    InvestigationDuplicated,
    InvestigationExported,
    InvestigationImported,
    NoteAdded,
    NoteUpdated,
    NoteDeleted,
    /// Ejecución de un módulo de recolección.
    CollectionRun,
    /// Ejecución que quedó a medias (la aplicación se cerró durante la tarea).
    CollectionInterrupted,
    /// El analista verifica, disputa o refuta una relación (o la devuelve al cálculo automático).
    RelationshipStatusChanged,
    /// El motor de inferencia añade o retira relaciones inferidas.
    InferenceUpdated,
    /// Vista del mapa guardada (nueva o sustituida).
    GraphViewSaved,
    GraphViewDeleted,
    /// Informe exportado (formato, título y SHA-256 del archivo).
    ReportExported,
}

impl ActivityAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvestigationCreated => "investigation.created",
            Self::InvestigationUpdated => "investigation.updated",
            Self::InvestigationDuplicated => "investigation.duplicated",
            Self::InvestigationExported => "investigation.exported",
            Self::InvestigationImported => "investigation.imported",
            Self::NoteAdded => "note.added",
            Self::NoteUpdated => "note.updated",
            Self::NoteDeleted => "note.deleted",
            Self::CollectionRun => "collection.run",
            Self::CollectionInterrupted => "collection.interrupted",
            Self::RelationshipStatusChanged => "relationship.status_changed",
            Self::InferenceUpdated => "inference.updated",
            Self::GraphViewSaved => "graph_view.saved",
            Self::GraphViewDeleted => "graph_view.deleted",
            Self::ReportExported => "report.exported",
        }
    }
}
